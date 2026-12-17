import asyncio
import copy
import hashlib
import json
import logging
import os
import sqlite3
import time
from collections.abc import Awaitable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal, TypedDict

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

Address = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Signature = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]
Positive = Annotated[int, Field(gt=0)]
NonNegative = Annotated[int, Field(ge=0)]
Phase = Literal["PREVOTE", "PRECOMMIT"]
BLOCK_INTERVAL = 0.8
MAX_TRANSACTIONS = 100
SYNC_BATCH = 100
LOGGER = logging.getLogger("uvicorn.error")


class Account(TypedDict):
    balance: int
    nonce: int
    stake: int
    pub_key: str


State = dict[str, Account]


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def address_of(public_key: str) -> str:
    return hashlib.sha256(bytes.fromhex(public_key)).hexdigest()[:40]


def new_key() -> dict[str, str]:
    key = Ed25519PrivateKey.generate()
    public_key = key.public_key().public_bytes_raw().hex()
    return {"address": address_of(public_key), "pub_key": public_key,
            "private_key": key.private_bytes_raw().hex()}


def write_key(path: Path, key: dict[str, str]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(key, file, indent=2)
        file.write("\n")


def read_key(path: Path) -> tuple[Ed25519PrivateKey, str, str]:
    data = json.loads(path.read_text())
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["private_key"]))
    public_key = key.public_key().public_bytes_raw().hex()
    address = address_of(public_key)
    if data["pub_key"] != public_key or data["address"] != address:
        raise ValueError(f"Несогласованные данные ключа в {path}")
    return key, address, public_key


def sign(key: Ed25519PrivateKey, value) -> str:
    return key.sign(canonical(value)).hex()


def verifies(public_key: str, signature: str, value) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
        key.verify(bytes.fromhex(signature), canonical(value))
        return True
    except (ValueError, InvalidSignature):
        return False


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Transaction(Message):
    sender: Address
    recipient: Address
    amount: Positive
    nonce: Positive
    tx_type: Literal["transfer", "stake"]
    pub_key: Hash
    signature: Signature

    def signing_data(self) -> dict:
        return self.model_dump(exclude={"signature"})


class Vote(Message):
    height: Positive
    round: NonNegative
    phase: Phase
    block_hash: Hash | None
    voter: Address
    signature: Signature

    def signing_data(self, chain_id: str) -> dict:
        return {"chain_id": chain_id, **self.model_dump(exclude={"signature"})}


class Block(Message):
    height: Positive
    round: NonNegative
    timestamp: NonNegative
    prev_hash: Hash
    proposer: Address
    transactions: list[Transaction] = Field(max_length=MAX_TRANSACTIONS)
    state_root: Hash
    commits: list[Vote] = Field(default_factory=list)

    def block_hash(self) -> str:
        return digest(self.model_dump(exclude={"commits"}))

    def value_hash(self) -> str:
        return digest(self.model_dump(exclude={"commits", "round", "proposer"}))


class Proposal(Message):
    block: Block
    valid_round: NonNegative | None = None
    prevotes: list[Vote] = Field(default_factory=list)
    signature: Signature

    @staticmethod
    def signing_data(chain_id: str, block_hash: str, valid_round: int | None) -> dict:
        return {"chain_id": chain_id, "block_hash": block_hash, "valid_round": valid_round}


class GenesisAccount(Message):
    balance: NonNegative
    nonce: NonNegative
    stake: NonNegative
    pub_key: Hash


class Genesis(Message):
    accounts: dict[Address, GenesisAccount]


def empty_account() -> Account:
    return {"balance": 0, "nonce": 0, "stake": 0, "pub_key": ""}


def apply_tx(state: State, tx: Transaction) -> None:
    sender = state.get(tx.sender)
    if address_of(tx.pub_key) != tx.sender or not verifies(tx.pub_key, tx.signature, tx.signing_data()):
        raise ValueError("Неверный открытый ключ или подпись транзакции")
    if sender is None or sender["balance"] < tx.amount:
        raise ValueError("Недостаточно средств")
    if sender["pub_key"] and sender["pub_key"] != tx.pub_key:
        raise ValueError("Открытый ключ не совпадает с ключом аккаунта")
    if tx.nonce != sender["nonce"] + 1:
        raise ValueError(f"Ожидаемый nonce: {sender['nonce'] + 1}")
    if tx.tx_type == "stake" and tx.recipient != tx.sender:
        raise ValueError("Получателем stake должен быть отправитель")

    sender["balance"] -= tx.amount
    sender["nonce"] = tx.nonce
    sender["pub_key"] = tx.pub_key
    if tx.tx_type == "stake":
        sender["stake"] += tx.amount
    else:
        state.setdefault(tx.recipient, empty_account())["balance"] += tx.amount


@dataclass
class Candidate:
    proposal: Proposal
    state: State
    block_hash: str
    value_hash: str


class Node:
    def __init__(self, genesis_path: Path, key_path: Path, db_path: Path, peers: list[str]):
        genesis = Genesis.model_validate_json(genesis_path.read_bytes())
        self.state: State = {address: account.model_dump() for address, account in genesis.accounts.items()}
        if any(address_of(account["pub_key"]) != address for address, account in self.state.items()):
            raise ValueError("Адрес в genesis не соответствует открытому ключу")
        self.chain_id = digest(genesis.model_dump())
        self.chain: list[Block] = []
        self.last_hash = self.chain_id
        self._set_validators()
        self.key, self.address, _ = read_key(key_path)
        self.peers = peers
        self.mempool: dict[str, Transaction] = {}
        self.seen_txs: set[str] = set()
        self.sync_needed = asyncio.Event()
        self.gossip_tasks: set[asyncio.Task] = set()

        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(db_path)
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, data TEXT)")
            self.db.execute("CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, data TEXT)")
            identity = f"{self.chain_id}/{self.address}"
            self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('identity', ?)", (identity,))
            if self.db.execute("SELECT data FROM metadata WHERE name = 'identity'").fetchone()[0] != identity:
                raise ValueError("База данных принадлежит другому узлу или сети")
        for (data,) in self.db.execute("SELECT data FROM blocks ORDER BY height"):
            block = Block.model_validate_json(data)
            self._apply_block(block, self._check_committed(block))

        self._reset_height()
        saved = self.db.execute("SELECT data FROM metadata WHERE name = 'consensus'").fetchone()
        if saved:
            checkpoint = json.loads(saved[0])
            self._enter_round(checkpoint["round"])
            if checkpoint["lock"] is not None:
                locked_block, proof = checkpoint["lock"]
                self.lock = Block.model_validate(locked_block), [Vote.model_validate(vote) for vote in proof]
            if checkpoint["proposal"] is not None:
                self.own_proposal = Proposal.model_validate(checkpoint["proposal"])
                self.receive_proposal(self.own_proposal)
            for data in checkpoint["votes"]:
                vote = Vote.model_validate(data)
                self.own_votes[vote.phase] = vote
                self.receive_vote(vote)

    @property
    def height(self) -> int:
        return len(self.chain) + 1

    def _set_validators(self) -> None:
        self.validators = {address: account["stake"] for address, account in sorted(self.state.items())
                           if account["stake"] > 0}
        self.total_stake = sum(self.validators.values())
        if not self.total_stake:
            raise ValueError("Сети нужен хотя бы один активный валидатор")

    def proposer(self, height: int, round_number: int) -> str:
        return list(self.validators)[(height + round_number) % len(self.validators)]

    def _enter_round(self, round_number: int) -> None:
        self.round = round_number
        self.round_started = max(self.ready_at, time.monotonic())
        self.own_votes: dict[Phase, Vote] = {}
        self.own_proposal: Proposal | None = None
        self.next_broadcast = 0.0

    def _reset_height(self) -> None:
        self.proposals: dict[int, Candidate] = {}
        self.votes: dict[tuple[int, Phase], dict[str, Vote]] = {}
        self.latest_rounds: dict[str, int] = {}
        self.lock: tuple[Block, list[Vote]] | None = None
        self.ready_at = time.monotonic() + BLOCK_INTERVAL
        self._enter_round(0)

    def _save_consensus(self) -> None:
        lock = None
        if self.lock is not None:
            block, proof = self.lock
            lock = [block.model_dump(), [vote.model_dump() for vote in proof]]
        data = canonical({"round": self.round, "lock": lock,
                          "proposal": self.own_proposal and self.own_proposal.model_dump(),
                          "votes": [vote.model_dump() for vote in self.own_votes.values()]})
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES ('consensus', ?)", (data,))

    def _verify_vote(self, vote: Vote) -> bool:
        return (vote.voter in self.validators
                and verifies(self.state[vote.voter]["pub_key"], vote.signature, vote.signing_data(self.chain_id)))

    def _has_quorum(self, voters: Iterable[str]) -> bool:
        return sum(self.validators[voter] for voter in voters) * 3 > self.total_stake * 2

    def _verify_certificate(self, votes: list[Vote], block: Block, phase: Phase) -> bool:
        if len(votes) > len(self.validators):
            return False
        block_hash = block.block_hash()
        voters: set[str] = set()
        for vote in votes:
            if (vote.voter in voters or vote.height != block.height or vote.round != block.round
                    or vote.phase != phase or vote.block_hash != block_hash or not self._verify_vote(vote)):
                return False
            voters.add(vote.voter)
        return self._has_quorum(voters)

    def _certificate(self, round_number: int, phase: Phase, block_hash: str | None) -> list[Vote]:
        votes = self.votes.get((round_number, phase), {})
        matching = [votes[voter] for voter in sorted(votes) if votes[voter].block_hash == block_hash]
        return matching if self._has_quorum(vote.voter for vote in matching) else []

    def _block_state(self, block: Block) -> State:
        if block.height != self.height or block.prev_hash != self.last_hash:
            raise ValueError("Неверная высота или ссылка на предыдущий блок")
        if block.proposer != self.proposer(block.height, block.round):
            raise ValueError("Неверный лидер раунда")
        if self.chain and block.timestamp <= self.chain[-1].timestamp:
            raise ValueError("Время блока должно возрастать")
        state = copy.deepcopy(self.state)
        for tx in block.transactions:
            apply_tx(state, tx)
        if digest(state) != block.state_root:
            raise ValueError("Неверный state_root")
        return state

    def _check_committed(self, block: Block) -> State:
        if not self._verify_certificate(block.commits, block, "PRECOMMIT"):
            raise ValueError("Неверный кворум PRECOMMIT")
        return self._block_state(block)

    def _apply_block(self, block: Block, state: State) -> None:
        self.chain.append(block)
        self.last_hash = block.block_hash()
        self.state = state
        self._set_validators()
        for tx in block.transactions:
            tx_hash = digest(tx.model_dump())
            self.seen_txs.add(tx_hash)
            self.mempool.pop(tx_hash, None)
        self.mempool = {tx_hash: tx for tx_hash, tx in self.mempool.items()
                        if tx.nonce > state[tx.sender]["nonce"] and tx.amount <= state[tx.sender]["balance"]}

    def _commit(self, block: Block, state: State) -> None:
        with self.db:
            self.db.execute("INSERT INTO blocks VALUES (?, ?)", (block.height, block.model_dump_json()))
            self.db.execute("DELETE FROM metadata WHERE name = 'consensus'")
        self._apply_block(block, state)
        self._reset_height()
        LOGGER.info("Committed height=%d round=%d txs=%d", block.height, block.round, len(block.transactions))

    def receive_proposal(self, proposal: Proposal) -> None:
        block = proposal.block
        if block.height > self.height:
            self.sync_needed.set()
            return
        if block.height < self.height or block.round in self.proposals:
            return
        block_hash = block.block_hash()
        if block.commits or block.proposer != self.proposer(block.height, block.round):
            raise ValueError("Неверный лидер или состав предложения")
        if not verifies(self.state[block.proposer]["pub_key"], proposal.signature,
                        Proposal.signing_data(self.chain_id, block_hash, proposal.valid_round)):
            raise ValueError("Неверная подпись предложения")
        if proposal.valid_round is None:
            if proposal.prevotes:
                raise ValueError("Для доказательства PREVOTE требуется valid_round")
        elif (proposal.valid_round >= block.round
              or not self._verify_certificate(proposal.prevotes, self._in_round(block, proposal.valid_round), "PREVOTE")):
            raise ValueError("Неверное доказательство PREVOTE предыдущего раунда")
        self.proposals[block.round] = Candidate(proposal, self._block_state(block), block_hash, block.value_hash())

    def receive_vote(self, vote: Vote) -> None:
        if vote.height > self.height:
            self.sync_needed.set()
            return
        if vote.height < self.height:
            return
        votes = self.votes.setdefault((vote.round, vote.phase), {})
        if vote.voter in votes:
            return
        if not self._verify_vote(vote):
            if not votes:
                self.votes.pop((vote.round, vote.phase))
            raise ValueError("Неверная подпись или отправитель голоса")
        votes[vote.voter] = vote
        self.latest_rounds[vote.voter] = max(vote.round, self.latest_rounds.get(vote.voter, 0))

    def _in_round(self, block: Block, round_number: int) -> Block:
        return block.model_copy(update={"round": round_number, "proposer": self.proposer(block.height, round_number)})

    def _make_proposal(self) -> None:
        # Carry the newest certified value into the new round. Only its round and proposer change.
        block, proof = self.lock if self.lock else (None, [])
        for candidate in self.proposals.values():
            previous = candidate.proposal
            if previous.valid_round is not None and previous.valid_round < self.round:
                if block is None or previous.valid_round > block.round:
                    block, proof = self._in_round(previous.block, previous.valid_round), previous.prevotes
            previous_block = previous.block
            if previous_block.round < self.round and (block is None or previous_block.round > block.round):
                prevotes = self._certificate(previous_block.round, "PREVOTE", candidate.block_hash)
                if prevotes:
                    block, proof = previous_block, prevotes
        valid_round = block.round if block else None
        if block is not None:
            block = self._in_round(block, self.round)
        else:
            state = copy.deepcopy(self.state)
            transactions = []
            for _, tx in sorted(self.mempool.items()):
                try:
                    apply_tx(state, tx)
                except ValueError:
                    continue
                transactions.append(tx)
                if len(transactions) == MAX_TRANSACTIONS:
                    break
            timestamp = time.time_ns() // 1_000_000
            if self.chain:
                timestamp = max(timestamp, self.chain[-1].timestamp + 1)
            block = Block(height=self.height, round=self.round, timestamp=timestamp, prev_hash=self.last_hash,
                          proposer=self.address, transactions=transactions, state_root=digest(state))
        signature = sign(self.key, Proposal.signing_data(self.chain_id, block.block_hash(), valid_round))
        self.own_proposal = Proposal(block=block, valid_round=valid_round, prevotes=proof, signature=signature)
        self._save_consensus()
        self.receive_proposal(self.own_proposal)
        self.next_broadcast = 0.0

    def _cast(self, phase: Phase, block_hash: str | None) -> None:
        data = {"height": self.height, "round": self.round, "phase": phase,
                "block_hash": block_hash, "voter": self.address}
        vote = Vote(**data, signature=sign(self.key, {"chain_id": self.chain_id, **data}))
        self.own_votes[phase] = vote
        # Persist before signing anything else or exposing the signed message to peers.
        self._save_consensus()
        self.receive_vote(vote)
        self.next_broadcast = 0.0

    def _can_prevote(self, candidate: Candidate) -> bool:
        if self.lock is None:
            return True
        locked_block, _ = self.lock
        valid_round = candidate.proposal.valid_round
        return (candidate.value_hash == locked_block.value_hash()
                or (valid_round is not None and valid_round >= locked_block.round))

    def _advance_round(self) -> None:
        # Greater than one third proves that at least one honest validator reached this round.
        stake = 0
        for voter, round_number in sorted(self.latest_rounds.items(), key=lambda item: item[1], reverse=True):
            if round_number <= self.round:
                return
            stake += self.validators[voter]
            if stake * 3 > self.total_stake:
                self._enter_round(round_number)
                self._save_consensus()
                return

    def _consensus_step(self) -> None:
        for round_number, candidate in self.proposals.items():
            commits = self._certificate(round_number, "PRECOMMIT", candidate.block_hash)
            if commits:
                block = candidate.proposal.block.model_copy(update={"commits": commits})
                self._commit(block, candidate.state)
                return

        self._advance_round()
        elapsed = time.monotonic() - self.round_started
        if elapsed < 0:
            return
        timeout = 3.0 + 0.5 * min(self.round, 6)
        if self.address in self.validators:
            if self.own_proposal is None and self.address == self.proposer(self.height, self.round):
                self._make_proposal()
            candidate = self.proposals.get(self.round)
            if "PREVOTE" not in self.own_votes and (candidate or elapsed >= timeout / 3):
                choice = candidate.block_hash if candidate and self._can_prevote(candidate) else None
                self._cast("PREVOTE", choice)
            if "PREVOTE" in self.own_votes and "PRECOMMIT" not in self.own_votes:
                prevotes = self._certificate(self.round, "PREVOTE", candidate.block_hash) if candidate else []
                if candidate and prevotes:
                    self.lock = candidate.proposal.block, prevotes
                    self._cast("PRECOMMIT", candidate.block_hash)
                elif elapsed >= 2 * timeout / 3 or self._certificate(self.round, "PREVOTE", None):
                    self._cast("PRECOMMIT", None)
        if elapsed >= timeout:
            self._enter_round(self.round + 1)
            self._save_consensus()

    def accept_tx(self, tx: Transaction) -> tuple[str, bool]:
        tx_hash = digest(tx.model_dump())
        if tx_hash in self.seen_txs:
            return tx_hash, False
        accounts = {address: self.state[address].copy() for address in {tx.sender, tx.recipient}
                    if address in self.state}
        apply_tx(accounts, tx)
        self.seen_txs.add(tx_hash)
        self.mempool[tx_hash] = tx
        return tx_hash, True

    async def _broadcast(self, messages: list[tuple[str, Message]]) -> None:
        await asyncio.gather(*(self.client.post(f"{peer}{path}", json=message.model_dump())
                               for peer in self.peers for path, message in messages), return_exceptions=True)

    def gossip_tx(self, tx: Transaction) -> None:
        task = asyncio.create_task(self._broadcast([("/rpc/send_tx", tx)]))
        self.gossip_tasks.add(task)
        task.add_done_callback(self.gossip_tasks.discard)

    async def consensus_loop(self) -> None:
        while True:
            self._consensus_step()
            now = time.monotonic()
            if now >= self.next_broadcast:
                messages: list[tuple[str, Message]] = []
                if self.own_proposal:
                    messages.append(("/p2p/propose", self.own_proposal))
                messages.extend(("/p2p/vote", vote) for vote in self.own_votes.values())
                self.next_broadcast = now + 0.4
                await self._broadcast(messages)
            await asyncio.sleep(0.05)

    async def _sync_once(self) -> None:
        from_height = self.height
        responses = await asyncio.gather(*(self.client.get(f"{peer}/p2p/blocks", params={"from_h": from_height})
                                           for peer in self.peers), return_exceptions=True)
        for response in responses:
            if not isinstance(response, httpx.Response) or not response.is_success:
                continue
            try:
                blocks = response.json()
                if not isinstance(blocks, list):
                    continue
                for data in blocks[:SYNC_BATCH]:
                    block = Block.model_validate(data)
                    if block.height < self.height:
                        continue
                    self._commit(block, self._check_committed(block))
            except (ValueError, ValidationError):
                continue

    async def sync_loop(self) -> None:
        while True:
            self.sync_needed.clear()
            await self._sync_once()
            try:
                await asyncio.wait_for(self.sync_needed.wait(), timeout=1.0)
            except TimeoutError:
                pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    node = Node(Path(os.environ.get("GENESIS_FILE", "genesis.json")), Path(os.environ["KEY_FILE"]),
                Path(os.environ.get("DB_FILE", "chain.sqlite3")),
                [peer.strip().rstrip("/") for peer in os.environ.get("PEERS", "").split(",") if peer.strip()])
    app.state.node = node
    async with httpx.AsyncClient(timeout=0.5, trust_env=False) as node.client:
        tasks = [asyncio.create_task(loop()) for loop in (node.consensus_loop, node.sync_loop)]
        try:
            yield
        finally:
            tasks.extend(node.gossip_tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            node.db.close()


app = FastAPI(title="Учебный PoS/BFT блокчейн", lifespan=lifespan)


@app.post("/p2p/propose")
async def propose(proposal: Proposal, request: Request):
    try:
        request.app.state.node.receive_proposal(proposal)
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    return {"ok": True}


@app.post("/p2p/vote")
async def receive_vote(vote: Vote, request: Request):
    try:
        request.app.state.node.receive_vote(vote)
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    return {"ok": True}


@app.get("/p2p/blocks")
async def blocks(request: Request, from_h: Annotated[int, Query(ge=1)] = 1) -> list[Block]:
    return request.app.state.node.chain[from_h - 1:from_h - 1 + SYNC_BATCH]


@app.post("/rpc/send_tx")
async def send_tx(tx: Transaction, request: Request):
    node: Node = request.app.state.node
    try:
        tx_hash, accepted = node.accept_tx(tx)
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    if accepted:
        node.gossip_tx(tx)
    return {"tx_hash": tx_hash, "status": "accepted" if accepted else "known"}


@app.get("/rpc/account/{address}")
async def account(address: Address, request: Request):
    node: Node = request.app.state.node
    return {"address": address, **node.state.get(address, empty_account())}


@app.get("/rpc/status")
async def status(request: Request):
    node: Node = request.app.state.node
    return {"address": node.address, "chain_id": node.chain_id, "height": len(node.chain),
            "round": node.round, "proposer": node.proposer(node.height, node.round), "last_hash": node.last_hash,
            "state_root": digest(node.state), "mempool_size": len(node.mempool),
            "total_stake": node.total_stake, "validators": node.validators}
