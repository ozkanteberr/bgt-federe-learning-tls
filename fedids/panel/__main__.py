import argparse
import threading
import webbrowser

import uvicorn

from fedids.config import project_path
from fedids.data.dataset import DataPackage
from fedids.panel.controller import Controller
from fedids.panel.server import create_app


def main() -> None:
    parser = argparse.ArgumentParser(description="Live panel for the oral defence; it opens in the browser and is reachable from this computer only.")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    package = DataPackage.open(project_path("data_package"))
    app = create_app(Controller(package), package, args.port)
    url = f"http://127.0.0.1:{args.port}"
    print(f"Panel: {url}  (Ctrl+C closes the panel; use 'Kapat' in the panel to stop the containers)")
    if not args.no_browser:
        threading.Timer(1.5, webbrowser.open, [url]).start()
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
