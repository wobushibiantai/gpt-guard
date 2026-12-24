"""Compatibility shim. The ChatGPT-only client never reads or changes system proxy settings."""
class WindowsProxyManager:
    def __init__(self, backup_path):
        pass

    def status(self, guard_addr):
        return {"supported": False, "guard_active": False}
