import argparse
import json
import logging
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import httpx
from pydantic import TypeAdapter, model_validator

from genesis import NODES, ROOT
from node import Block, Message, Positive, digest, read_key
from wallet import request

NodeName = Literal["node1", "node2", "node3", "node4"]
URLS = {name: f"http://127.0.0.1:{8000 + index}" for index, name in enumerate(NODES, start=1)}
WAIT_SECONDS = 45
LOGGER = logging.getLogger(__name__)


class Operation(Message):
    sender: NodeName
    recipient: NodeName | None = None
    amount: Positive
    tx_type: Literal["transfer", "stake"] = "transfer"

    @model_validator(mode="after")
    def check_recipient(self):
        if self.tx_type == "transfer" and self.recipient is None:
            raise ValueError("Для перевода укажите recipient")
        if self.tx_type == "stake" and self.recipient not in (None, self.sender):
            raise ValueError("Для stake получателем может быть только отправитель")
        return self


DEFAULT_OPERATIONS = (
    Operation(sender="node1", recipient="node2", amount=25),
    Operation(sender="node2", recipient="node3", amount=15),
    Operation(sender="node3", recipient="node4", amount=10),
    Operation(sender="node4", recipient="node1", amount=5),
)


def compose_command() -> list[str]:
    if shutil.which("docker"):
        result = subprocess.run(["docker", "compose", "version"], capture_output=True, cwd=ROOT)
        if result.returncode == 0:
            return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    raise RuntimeError("Не найден Docker Compose")


def run_logged(*command: str) -> str:
    LOGGER.info("$ %s", subprocess.list2cmdline(command))
    lines = []
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as process:
        for line in process.stdout:
            lines.append(line)
            LOGGER.info("%s", line.rstrip())
        if process.wait():
            raise subprocess.CalledProcessError(process.returncode, command)
    return "".join(lines)


def wait_for(check, description: str):
    deadline = time.monotonic() + WAIT_SECONDS
    last_error = None
    while time.monotonic() < deadline:
        try:
            result = check()
            if result is not None:
                return result
        except httpx.RequestError as error:
            last_error = error
        time.sleep(0.25)
    raise TimeoutError(f"За {WAIT_SECONDS} с не удалось {description}") from last_error


def get(client: httpx.Client, name: str, path: str, **kwargs):
    return request(client, "GET", URLS[name] + path, **kwargs)


def ready_nodes(client: httpx.Client, addresses: dict[str, str]) -> dict | None:
    statuses = {name: get(client, name, "/rpc/status") for name in NODES}
    for name, status in statuses.items():
        if status["address"] != addresses[name]:
            raise RuntimeError(f"На порту {URLS[name]} отвечает другой валидатор")
    if len({status["chain_id"] for status in statuses.values()}) != 1:
        raise RuntimeError("Узлы отвечают из разных цепочек")
    if not all(status["height"] > 0 for status in statuses.values()):
        return None
    return {name: status["height"] for name, status in statuses.items()}


def balances(client: httpx.Client, addresses: dict[str, str], label: str) -> None:
    for name, address in addresses.items():
        account = get(client, name, f"/rpc/account/{address}")
        LOGGER.info("%s %s %s balance=%d stake=%d nonce=%d",
                    label, name, address, account["balance"], account["stake"], account["nonce"])


def confirm(client: httpx.Client, sender: str, cursor: int, tx_hash: str) -> None:
    def find_block():
        nonlocal cursor
        for data in get(client, sender, "/p2p/blocks", params={"from_h": cursor}):
            if any(digest(tx) == tx_hash for tx in data["transactions"]):
                return Block.model_validate(data)
            cursor = data["height"] + 1
        return None

    block = wait_for(find_block, f"найти транзакцию {tx_hash} в цепочке {sender}")
    block_hash = block.block_hash()
    for name in NODES:
        def verify():
            batch = get(client, name, "/p2p/blocks", params={"from_h": block.height})
            if not batch:
                return None
            peer_block = Block.model_validate(batch[0])
            if peer_block.block_hash() != block_hash:
                raise RuntimeError(f"У {name} другой блок на высоте {block.height}")
            return len(peer_block.commits)

        signatures = wait_for(verify, f"подтвердить блок {block.height} на {name}")
        LOGGER.info("Подтверждение %s height=%d block_hash=%s precommits=%d tx=%s",
                    name, block.height, block_hash, signatures, tx_hash)


def execute(client: httpx.Client, operation: Operation, addresses: dict[str, str]) -> None:
    sender = operation.sender
    recipient = operation.recipient or sender
    start = get(client, sender, "/rpc/status")["height"] + 1
    arguments = ["wallet.py", "--rpc", URLS[sender]]
    if operation.tx_type == "transfer":
        arguments.extend(["send", f"keys/{sender}.json", addresses[recipient], str(operation.amount)])
    else:
        arguments.extend(["stake", f"keys/{sender}.json", str(operation.amount)])
    LOGGER.info("Операция %s %s -> %s amount=%d", operation.tx_type, sender, recipient, operation.amount)
    response = json.loads(run_logged(sys.executable, *arguments))
    confirm(client, sender, start, response["tx_hash"])


def save_node_logs(compose: list[str], log_dir: Path, since: str) -> bool:
    path = log_dir / "nodes.log"
    try:
        with path.open("w", encoding="utf-8") as stream:
            subprocess.run([*compose, "logs", "--no-color", "--timestamps", "--since", since],
                           cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, timeout=30, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        LOGGER.error("Не удалось выгрузить все логи контейнеров в %s: %s", path, error)
        return False
    LOGGER.info("Логи контейнеров: %s", path)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Запустить четыре узла и записать результаты транзакций")
    parser.add_argument("--transactions", type=Path, help="JSON-файл с массивом операций")
    options = parser.parse_args()
    started = datetime.now(timezone.utc)
    log_dir = ROOT / "logs" / started.strftime("%Y%m%dT%H%M%S.%fZ")
    log_dir.mkdir(parents=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler(log_dir / "demo.log", encoding="utf-8")])
    logging.getLogger("httpx").setLevel(logging.WARNING)
    LOGGER.info("Журнал сценария: %s", log_dir / "demo.log")

    compose = None
    result = 0
    try:
        operations = DEFAULT_OPERATIONS
        if options.transactions is not None:
            operations = TypeAdapter(tuple[Operation, ...]).validate_json(options.transactions.read_bytes())
            if not operations:
                raise ValueError("Файл сценария должен содержать хотя бы одну операцию")
        run_logged(sys.executable, "genesis.py")
        addresses = {name: read_key(ROOT / "keys" / f"{name}.json")[1] for name in NODES}
        compose = compose_command()
        run_logged(*compose, "up", "--build", "--detach")
        run_logged(*compose, "ps")
        with httpx.Client(timeout=1, trust_env=False) as client:
            heights = wait_for(lambda: ready_nodes(client, addresses), "дождаться первого блока на всех четырёх узлах")
            LOGGER.info("Узлы готовы, текущие высоты: %s", heights)
            balances(client, addresses, "До операций")
            for operation in operations:
                execute(client, operation, addresses)
            balances(client, addresses, "После операций")
        LOGGER.info("Выполнено операций: %d", len(operations))
    except KeyboardInterrupt:
        LOGGER.warning("Сценарий прерван")
        result = 130
    except (OSError, RuntimeError, ValueError, KeyError, httpx.HTTPError, subprocess.SubprocessError) as error:
        LOGGER.error("Сценарий завершился ошибкой: %s", error)
        result = 1
    finally:
        if compose is not None:
            saved = save_node_logs(compose, log_dir, started.isoformat(timespec="seconds"))
            if not saved and result == 0:
                result = 1
    return result


if __name__ == "__main__":
    sys.exit(main())
