import os
import threading

from blockchain.blockchain import app as node_app
from blockchain_client.blockchain_client import app as client_app


def run_node():
    # Run the API separately so the customer website can call it on port 5001.
    node_app.run(
        host="127.0.0.1",
        port=int(os.environ.get("VEHICLECHAIN_NODE_PORT", "5001")),
        debug=False,
        use_reloader=False,
        threaded=True,
    )


if __name__ == "__main__":
    if not os.environ.get("VEHICLECHAIN_ADMIN_TOKEN"):
        print("Local mechanic authorization token: " + node_app.config["ADMIN_TOKEN"])
    print("VehicleChain node: http://127.0.0.1:5001")
    print("VehicleChain interface: http://127.0.0.1:8000")
    # Start the API in the background, then keep the customer website in front.
    threading.Thread(target=run_node, daemon=True).start()
    client_app.run(
        host="127.0.0.1",
        port=int(os.environ.get("VEHICLECHAIN_CLIENT_PORT", "8000")),
        debug=False,
        use_reloader=False,
        threaded=True,
    )

