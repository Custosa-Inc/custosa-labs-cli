/* A real terminal for a test: a python3 script that runs a command in a pty and answers its questions. */
import { spawnSync } from "node:child_process";

export const HAS_PTY = process.platform !== "win32" && spawnSync("python3", ["-c", "import pty"]).status === 0;

/* Runs argv in a pty. steps: [[text to wait for, bytes to send], ...]. Prints the transcript, then "EXIT <code>". */
export const DRIVER = String.raw`
import os, pty, sys, json, time, select
steps = json.loads(sys.argv[1]); argv = json.loads(sys.argv[2])
pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)
buf = b""
def until(text, t=20):
    global buf
    end = time.time() + t
    while time.time() < end:
        if text.encode() in buf: return True
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try: d = os.read(fd, 4096)
            except OSError: return False
            if not d: return False
            buf += d
    return False
for wait, send in steps:
    if not until(wait):
        sys.stdout.write(buf.decode(errors="replace")); print("\nMISSING " + wait); os.kill(pid, 9); os.waitpid(pid, 0); sys.exit(0)
    buf = buf.replace(wait.encode(), b"<" + wait.encode() + b">", 1)
    time.sleep(0.3); os.write(fd, send.encode())
end = time.time() + 20
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.1)
    if r:
        try: d = os.read(fd, 4096)
        except OSError: break
        if not d: break
        buf += d
st = None
for _ in range(100):
    p, st = os.waitpid(pid, os.WNOHANG)
    if p: break
    time.sleep(0.1)
else:
    os.kill(pid, 9); _, st = os.waitpid(pid, 0); buf += b"\nKILLED: still running"
sys.stdout.write(buf.decode(errors="replace")); print("\nEXIT %d" % os.waitstatus_to_exitcode(st))
`;
