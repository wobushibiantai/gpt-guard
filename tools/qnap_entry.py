"""QNAP installation. One verified bundle, two independent service processes."""
import asyncio, gzip, json, os, pathlib, socket, sys, time, zipfile, hashlib, shutil, subprocess, tempfile, runpy
from pathlib import Path
os.umask(0o077)
archive=Path(sys.argv[0]).absolute()
stage=Path(tempfile.mkdtemp(prefix='guard-'))
kind=sys.argv[1]
with zipfile.ZipFile(archive) as z:
    if kind=='node':
        z.extract("node.yaml",stage)
        with z.open("mihomo.gz") as f, gzip.GzipFile(fileobj=f) as raw, (stage/"mihomo").open("wb") as dest:
            shutil.copyfileobj(raw,dest)
        binary=stage/"mihomo"
        if hashlib.sha256(binary.read_bytes()).hexdigest()!="19cbe7ba1523a92ed2d0a30716ea093de57db05b7844db23de2b9c21fd7a1afa":
            raise ValueError("Unexpected node runtime")
        binary.chmod(0o700)
        os.rename(stage/"node.yaml",stage/"config.yaml")
        print("Starting dedicated upstream node on 127.0.0.1:19871")
        os.execv(str(binary),[str(binary),'-d',str(stage)])
    if kind!='server':
        raise ValueError(kind)
    for f in z.namelist():
        if f.startswith(('gpt_guard/','windows/','data/')) or f in ('main.py','preflight.py'):
            z.extract(f,stage)
os.chdir(stage)
sys.path.insert(0,str(stage))
persist=Path('/state')
if not persist.is_dir():raise RuntimeError('persistent directory missing')
(stage/'data/state.json').symlink_to(persist/'state.json')
import preflight
try:
    # After commissioning keep the status page reachable during a node outage.
    for attempt in (range(4) if not (persist/'state.json').exists() else []):
        try:
            asyncio.run(preflight.main(stage/'data'))
            break
        except Exception as exc:
            print(type(exc).__name__,str(exc)[:260])
            if attempt==3:raise
            time.sleep(5)
    print('Waiting for service ports. Traffic remains blocked until an exact match.')
    settings=json.loads((stage/'data/config.json').read_text('utf8'))
    def free():
        try:
            for port in [18888,18889]:
                with socket.socket() as sock:
                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    sock.bind((settings['nas_advertised_host'],port))
            return True
        except OSError:return False
    while not free():
        time.sleep(2)
    sys.argv=['main.py','--data-dir',str(stage/'data')]
    runpy.run_path(str(stage/'main.py'),run_name='__main__')
finally:
    print("Service stopped")
