import argparse
import json
import os
import sys
from pathlib import Path

import httpx

from node import Transaction, new_key, read_key, sign, write_key


def request(client: httpx.Client, method: str, path: str, **kwargs):
    response = client.request(method, path, **kwargs)
    response.raise_for_status()
    return response.json()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Кошелёк учебного блокчейна")
    parser.add_argument("--rpc", default=os.environ.get("BLOCKCHAIN_RPC", "http://127.0.0.1:8001"))
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("new", help="создать кошелёк")
    new.add_argument("file", type=Path)
    balance = commands.add_parser("balance", help="показать состояние аккаунта")
    balance.add_argument("address")
    send = commands.add_parser("send", help="перевести средства")
    send.add_argument("key", type=Path)
    send.add_argument("recipient")
    send.add_argument("amount", type=int)
    stake = commands.add_parser("stake", help="увеличить стейк аккаунта")
    stake.add_argument("key", type=Path)
    stake.add_argument("amount", type=int)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "new":
            key = new_key()
            write_key(args.file, key)
            print(key["address"])
            return 0

        with httpx.Client(base_url=args.rpc, timeout=5.0, trust_env=False) as client:
            if args.command == "balance":
                result = request(client, "GET", f"/rpc/account/{args.address}")
            else:
                if args.amount <= 0:
                    raise ValueError("Сумма должна быть положительной")
                key, sender, public_key = read_key(args.key)
                account = request(client, "GET", f"/rpc/account/{sender}")
                is_stake = args.command == "stake"
                data = {"sender": sender, "recipient": sender if is_stake else args.recipient,
                        "amount": args.amount, "nonce": account["nonce"] + 1,
                        "tx_type": "stake" if is_stake else "transfer", "pub_key": public_key}
                tx = Transaction(**data, signature=sign(key, data))
                result = request(client, "POST", "/rpc/send_tx", json=tx.model_dump())
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except httpx.HTTPStatusError as error:
        print(f"RPC {error.response.status_code}: {error.response.text}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, httpx.RequestError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
