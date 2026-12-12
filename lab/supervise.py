"""Guest-only gNB supervision. Retry policy never sees a classifier result."""
import csv
import json
import random
import sys
import threading
import time
from pathlib import Path


class Supervisor:
    def __init__(self, out, start, shutdown, budget=3):
        self.out, self.start, self.shutdown = out, start, shutdown
        self.budget = budget
        self.proc = None
        self.generation = 0

    def event(self, kind, **info):
        with (self.out / "events.jsonl").open("a") as f:
            print(json.dumps(dict(event=kind, generation=self.generation,
                                  seconds=round(time.monotonic(), 6), **info)), file=f)

    def ready(self):
        if self.proc is not None:
            rc = self.proc.poll()
            if rc is None:
                return
            self.event("exit", pid=self.proc.pid, rc=rc)
            if self.generation > self.budget:
                raise RuntimeError("gNB restart budget exhausted")
        self.generation += 1
        self.event("starting")
        self.proc = self.start(self.out / f"gnb-{self.generation}.log")
        self.event("ready", pid=self.proc.pid)

    def run(self, sequence, capture):
        serial = 0
        try:
            for slot, label in enumerate(sequence, 1):
                for attempt in (1, 2):
                    self.ready()
                    serial += 1
                    key = f"r{serial:03}"
                    self.event("begin", key=key, slot=slot, attempt=attempt)
                    print(key, slot, attempt, flush=True)
                    capture(self.out / key, label, slot, attempt, self.proc)
                    rc = self.proc.poll()
                    with (self.out / "labels.csv").open("a") as f:
                        csv.writer(f, lineterminator="\n").writerow([key, label])
                    self.event("end", key=key, slot=slot, attempt=attempt, rc=rc)
                    if rc is None:
                        break
                    if attempt == 2:
                        raise RuntimeError("gNB exited twice during the same slot")
            self.event("complete", slots=len(sequence), windows=serial)
        finally:
            if self.proc is not None:
                self.shutdown(self.proc)


def main(out, seed, repeats, interrupt):
    if not Path("/etc/ntrace-guest").is_file():
        raise SystemExit("Run inside the offline NTrace guest only")
    import collect as c

    rng = random.Random(seed)
    schedule = (c.SCENARIOS + ["silent_dn"]) * repeats
    rng.shuffle(schedule)
    if not 0 <= interrupt <= len(schedule):
        raise ValueError("interrupt slot out of range")
    out.mkdir()
    cfg = c.yaml.safe_load(Path("open5gs-gnb.yaml").read_text())
    cfg["linkIp"] = "192.0.2.1"
    Path("/tmp/gnb.yaml").write_text(c.yaml.safe_dump(cfg))

    def start(log):
        proc = c.launch(["nr-gnb", "-c", "/tmp/gnb.yaml"], log)
        if not c.wait_for(lambda: proc.poll() is not None or
                          "NG Setup procedure is successful" in log.read_text(), 25
                          ) or proc.poll() is not None:
            c.stop(proc)
            raise RuntimeError(f"NG Setup failed: {log}")
        return proc

    monitor = Supervisor(out, start, c.stop)
    monitor.event("plan", seed=seed, repeats=repeats, interrupt=interrupt)
    with c.MongoClient("mongodb://127.0.0.1:27017") as client:
        def capture(dest, label, slot, attempt, proc):
            done = threading.Event()

            def inject():
                while not done.wait(0.02):
                    if (dest / "ue.log").exists():
                        if proc.poll() is None:
                            monitor.event("inject_term", key=dest.name, pid=proc.pid)
                            proc.terminate()
                        return

            worker = None
            if interrupt == slot and attempt == 1:
                worker = threading.Thread(target=inject)
                worker.start()
            try:
                c.capture(client.open5gs.subscribers, dest, label, rng)
            finally:
                done.set()
                if worker:
                    worker.join()

        monitor.run(schedule, capture)


if __name__ == "__main__":
    main(Path(sys.argv[1]), *map(int, sys.argv[2:]))
