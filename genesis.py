import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from node import Genesis, new_key, read_key, write_key

ROOT = Path(__file__).resolve().parent
NODES = ("node1", "node2", "node3", "node4")


def create_genesis(genesis_path: Path, keys_path: Path) -> None:
    if genesis_path.exists() or keys_path.exists():
        genesis = Genesis.model_validate_json(genesis_path.read_bytes())
        addresses = set()
        for name in NODES:
            _, address, public_key = read_key(keys_path / f"{name}.json")
            addresses.add(address)
            if genesis.accounts.get(address) is None or genesis.accounts[address].pub_key != public_key:
                raise ValueError(f"Ключ {name} не соответствует genesis.json")
        if len(addresses) != len(NODES) or addresses != set(genesis.accounts):
            raise ValueError("Состав валидаторов в genesis.json и keys/ различается")
        return

    with TemporaryDirectory(dir=ROOT) as directory:
        staging = Path(directory)
        staged_keys = staging / "keys"
        staged_keys.mkdir(mode=0o700)
        accounts = {}
        for name in NODES:
            key = new_key()
            write_key(staged_keys / f"{name}.json", key)
            accounts[key["address"]] = {"balance": 1000, "nonce": 0, "stake": 100, "pub_key": key["pub_key"]}
        staged_genesis = staging / "genesis.json"
        staged_genesis.write_text(json.dumps({"accounts": accounts}, indent=2, sort_keys=True) + "\n")
        staged_keys.rename(keys_path)
        staged_genesis.rename(genesis_path)


def compose_config() -> str:
    lines = ["services:"]
    for index, name in enumerate(NODES, start=1):
        peers = ",".join(f"http://{other}:8000" for other in NODES if other != name)
        lines.extend([
            f"  {name}:",
            "    build: .",
            "    image: blockchain-bft-node:local",
            f"    container_name: bft_{name}",
            "    ports:",
            f'      - "{8000 + index}:8000"',
            "    environment:",
            "      GENESIS_FILE: /config/genesis.json",
            "      KEY_FILE: /config/validator.json",
            "      DB_FILE: /data/chain.sqlite3",
            f'      PEERS: "{peers}"',
            "    volumes:",
            "      - ./genesis.json:/config/genesis.json:ro",
            f"      - ./keys/{name}.json:/config/validator.json:ro",
            f"      - {name}_data:/data",
            "    networks: [bft_net]",
        ])
    lines.extend(["networks:", "  bft_net:", "    name: bft_net", "    driver: bridge", "volumes:"])
    lines.extend(f"  {name}_data:" for name in NODES)
    return "\n".join(lines) + "\n"


def main() -> int:
    try:
        create_genesis(ROOT / "genesis.json", ROOT / "keys")
        (ROOT / "docker-compose.yml").write_text(compose_config())
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"Ошибка инициализации: {error}", file=sys.stderr)
        return 1
    print("Готовы genesis.json, keys/ и docker-compose.yml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
