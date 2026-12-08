import logging
import os
import sys
from pathlib import Path

from .worker import Settings, Worker


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("AIWORKER_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    # Allow the API key to be passed as a file (systemd credentials / ansible-managed file).
    key_file = os.environ.get("ANTHROPIC_API_KEY_FILE")
    if key_file and not os.environ.get("ANTHROPIC_API_KEY"):
        os.environ["ANTHROPIC_API_KEY"] = Path(key_file).read_text().strip()
    w = Worker(Settings.from_env())
    args = sys.argv[1:]
    if args[:1] == ["once"] and len(args) == 3 and args[1] in ("triage", "extract"):
        # Process N jobs of one stage with direct calls, then exit (evaluation / debugging).
        w.run_once(args[1], int(args[2]))
    elif not args:
        w.run_forever()
    else:
        sys.exit("usage: aiworker [once triage|extract N]")


if __name__ == "__main__":
    main()
