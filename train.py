"""Train and evaluate the models from reproducible synthetic telemetry."""
import argparse
import json
from ml import train

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=2400)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    print(json.dumps(train(args.samples, args.seed), indent=2))
