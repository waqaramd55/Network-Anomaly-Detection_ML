"""python -m backend [--port 8000] [--reload]  -> starts the API server on 127.0.0.1."""
import argparse

import uvicorn


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m backend")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--reload", action="store_true", help="restart automatically when code changes (development)")
    args = ap.parse_args()
    print(f"API: http://127.0.0.1:{args.port}   interactive docs: http://127.0.0.1:{args.port}/docs")
    uvicorn.run("backend.main:create_app", factory=True, host="127.0.0.1", port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
