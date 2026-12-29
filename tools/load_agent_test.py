import sys
import time

sys.path.insert(0, sys.argv[1])
import frida  # noqa: E402

pid = int(sys.argv[2])
agent_path = sys.argv[3]

with open(agent_path, "r", encoding="utf-8") as f:
    source = f.read()

dm = frida.get_device_manager()
dev = dm.add_remote_device("127.0.0.1:27042")
session = dev.attach(pid)
script = session.create_script(source, runtime="qjs")
messages = []
script.on("message", lambda m, d: (messages.append(m), print("MSG:", m, flush=True)))
print("loading agent...", flush=True)
script.load()
print("loaded OK", flush=True)
time.sleep(2.5)
errors = [m for m in messages if m.get("type") == "error"]
print("error_count:", len(errors), flush=True)
session.detach()
sys.exit(1 if errors else 0)
