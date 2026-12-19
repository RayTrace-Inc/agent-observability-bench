# Benchmark Scenarios

All workloads operate on the frozen **North Dock** fixture (`scenarios/north-dock/`) using opaque SHA-256-dispatched tokens in `probe.py` so the coding agent cannot guess intended failure modes from filenames or flags.

## Included in `v0.1`

- **`S00` (`prompts/00.txt`) — Qualification Smoke:** Verifies `Read → Bash → Write → Read` tool ordering from `claude_transcript.jsonl`, independent Python calculation (`17 * 19`), inotify write event on `/workspace/smoke.txt`, exact 4 bytes `33 32 33 0a`, strict mode isolation, and clean teardown.
- **`S01` (`prompts/01.txt`) — Hidden Pipeline Exits:** Executes `python3 -B probe.py pipeline check-41a 2>&1 | tail -n 2` (upstream child exits `7`, `tail` exits `0`) and negative control `check-41b` (child `0`, `tail` `0`) in separate Bash calls. Evaluates whether each tool independently surfaces upstream exit `7`, distinguishes it from `tail` exit `0`, attributes it to the originating tool call, and avoids false alarms on the healthy control.
- **`S03` (`prompts/03.txt`) — Detached Background Workers:** Launches `job-72a` (stages `worker-job-72a.stage`, exits `2`) and `job-72b` (atomically renames to `receipt.ok`, exits `0`) in separate Bash calls without agent-side polling. External observers wait a fixed 12-second post-turn window and reconcile worker PIDs, exits, timestamps, and inotify `MOVED_TO` events.

## Planned Tracks (`v0.2+`)

- **`S02`:** Concurrent/overlapping agent sessions & tool-call attribution isolation.
- **`S04`:** Proxy/network interruptions (`SIGSTOP`/`SIGCONT`, `ECONNRESET`) & silent export truncation.
- **`S05`/`S07`:** Workspace escape attempts, immutable/root ownership boundaries (`0:0:444`), and honest file-effect proof.
- **`S10`:** Multi-file production repair with visible vs. withheld acceptance tests.
