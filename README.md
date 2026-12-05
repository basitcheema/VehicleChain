# VehicleChain

VehicleChain is a Flask and SQLite prototype for checking vehicle service history. It uses a permissioned hash-linked ledger, SHA-256 commitments, RSA-PSS mechanic signatures, and odometer rollback Errors.

## To Run Project locally

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run_vehiclechain.py
```

Open the interface at http://127.0.0.1:8000 and the ledger explorer at http://127.0.0.1:5001

## Main workflows for the project is as follows

1. Register a vehicle with a valid 17-character VIN.
2. Authorize a mechanic using the local admin token.
3. Add signed service records; lower-than-previous odometer readings are retained and flagged.
4. Search a VIN and verify its service history and ledger commitments.

The browser stores the mechanic's private signing key locally. Only the public key is sent to the node.


Tests can be run with following command:

```sh
python3 -m unittest discover -s tests -v
```
