# GPT Guard

在 Linux NAS 上统一转发团队的 ChatGPT 网页流量。Windows 专用浏览器窗口把匹配域名交给本地客户端，其他网站直连。客户端通过 TLS 连接 NAS。NAS 定期检查出口 IPv4 和地区，发现不匹配后阻止受保护请求，不自动更换节点。

## Windows 用户

安装 Python 3.11+ 和 Edge 或 Chrome。向管理员索取专属客户端 ZIP，解压后双击启动脚本。也可解压 GitHub 的 Windows 通用包，把可信管理员下发包中的整个 data 文件夹复制到同级目录，再运行 start.bat。通用包没有预置服务器或口令。专属包另含可选的 Clash 规则。

在本机面板打开 ChatGPT 专用窗口。访问 https://chatgpt.com/cdn-cgi/trace 核对 ip 和 loc，再切换到热点验证新请求被阻断。详见使用说明。

## 管理员部署

需要 Linux 主机网络、Docker Compose 和一个固定公网 IPv4 的上游节点。仅在可信局域网使用，不要把端口映射到公网。以下地址均为文档示例，请替换为 NAS 的实际地址、网卡子网、已验证的出口和地区。

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-setup.txt
.venv/bin/python prepare.py --nas-ip 192.0.2.10 --lan 192.0.2.0/24 --exit-ip 203.0.113.10 --country SG
~~~

1. 保存打印的证书指纹。初始化只需执行一次。可追加 --management-ip 指定仅管理地址，--deny-ip 排除设备，两个选项均可重复。--node-name 只用于显示。
2. 编辑 private/node.yaml，将示例 SOCKS5 节点替换为自己的单个 Mihomo 节点，名称保留 fixed。保持回环监听和唯一 MATCH 规则。确认主机端口 19871 未被占用。
3. 在项目根目录执行以下命令。等上游启动后运行预检，看到 READY 再启动 guard。

~~~sh
docker compose build guard
docker compose up -d upstream
docker compose run --rm --no-deps guard python preflight.py
docker compose up -d guard
~~~

4. 打开 https://192.0.2.10:18889 并核对自签名证书 SHA256 指纹。使用 private/config.json 中的 admin_token 下载客户端，私下分发给授权设备。18888 是客户端专用代理端口。停止服务可执行 docker compose down。

## 保护范围

仅覆盖 gpt_guard/config.py 中列出的域名及使用保护入口的请求。普通浏览器、其他应用和 OpenAI API 默认不受管控。探测与业务连接分开，无法保证轮换出口在两次检查之间保持不变。子网判断不能区分伪装成局域网来源的 NAT 流量。语音等 UDP 功能可能不可用。

## 协作

Fork 后在独立分支修改，运行下面的测试并在 Pull Request 中描述行为变化和验证步骤。提交问题前清理日志。请勿上传 private、data、专属客户端包、订阅链接或真实部署截图。

~~~sh
python -m pip install -r requirements-setup.txt
python -m unittest discover -s tests -v
~~~

运行时仅依赖 Python 标准库。cryptography 用于初始化及证书测试。tools/qnap_entry.py 是特定自包含部署的入口参考，常规部署使用 Compose。仓库暂未指定开源许可证。
