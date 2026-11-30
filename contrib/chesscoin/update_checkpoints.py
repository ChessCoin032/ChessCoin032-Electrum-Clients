#!/usr/bin/env python3
"""Extend electrum/chains/mainnet/checkpoints.json up to (near) the current ChessCoin tip.

Why: the client trusts checkpoints instead of verifying ChessCoin's PoS headers, and it has
to download every header after the last checkpoint on first start. Keeping checkpoints
recent makes first sync fast and keeps the trust anchor current. Run before each release.

A checkpoint is [hash of block 2016*k-1, target from that block's bits].

Mode 1 (default) -- from the ElectrumX servers:
- all servers download in parallel (shared queue of chunks), then every header must link
  to the previous one (scrypt), anchored on the last checkpoint already in the file;
- ElectrumX limits the cost per client IP ("excessive resource usage", code -101): a
  server that hits it is paused (cool-down doubles each time) and the other servers take
  over its chunks; the script only waits when all servers are paused;
- cross-check: every server must report the same hash for the newest checkpoint (since the
  chain is hash-linked, that implies the same chain); nothing is written otherwise.

Mode 2 (--from-node) -- from your own chesscoind (no ElectrumX load):
  checkpoint hashes and bits come from getblockhash/getblock over RPC.

Usage (from the repository root):
  python3 contrib/chesscoin/update_checkpoints.py
  python3 contrib/chesscoin/update_checkpoints.py --from-node --rpcuser USER --rpcpassword PASS [--rpcport 8324]
  (in mode 1, --rpcuser/--rpcpassword additionally cross-check against chesscoind)
Only the Python standard library is needed.
"""
import argparse, base64, hashlib, json, os, shutil, socket, ssl, sys, time, urllib.request

CHUNK = 2016
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FILE = os.path.join(HERE, "..", "..", "electrum", "chains", "mainnet", "checkpoints.json")
DEFAULT_SERVERS = ["54.36.163.33:57302:s", "51.178.41.236:57302:s", "54.38.157.243:57302:s"]
GENESIS = "0000048f94311e912681a9a25eb553e4a4d1703689c5f9a264c7b07245c7ff1f"
EXCESSIVE_RESOURCE_USAGE = -101


def scrypt_hash(raw80: bytes) -> str:
    return hashlib.scrypt(raw80, salt=raw80, n=1024, r=1, p=1, dklen=32)[::-1].hex()


def bits_to_target(bits: int) -> int:  # arith_uint256::SetCompact (as electrum/blockchain.py)
    size = (bits >> 24) & 0xff
    word = bits & 0x007fffff
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))


class ResourceLimit(Exception):
    pass


class Server:
    def __init__(self, spec: str, args):
        self.spec, self.args = spec, args
        host, port, self.proto = (spec.split(":") + ["s"])[:3]
        self.host, self.port = host, int(port)
        self.name = f"{host}:{port}"
        self.f = None
        try:
            self.connect(verbose=True)
        except ResourceLimit:
            self.close()
            print(f"  {self.name}: rate-limited right now (excessive resource usage) -- will try it later")

    def connect(self, verbose=False):
        self.close()
        sock = socket.create_connection((self.host, self.port), timeout=self.args.timeout)
        if self.proto == "s":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # self-signed certs; trust comes from the checkpoint anchor
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        self.f = sock.makefile("rwb")
        self.id = 0
        ver = self.call("server.version", ["chesscoin-checkpoints", "1.4"])
        feats = self.call("server.features", [])
        if feats.get("genesis_hash") != GENESIS:
            raise RuntimeError(f"{self.name}: wrong chain, genesis {feats.get('genesis_hash')}")
        if verbose:
            print(f"  {self.name}: {ver[0]} protocol {ver[1]}")

    def close(self):
        if self.f:
            try: self.f.close()
            except Exception: pass
            self.f = None

    def call(self, method, params):
        self.id += 1
        self.f.write((json.dumps({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}) + "\n").encode())
        self.f.flush()
        while True:
            line = self.f.readline()
            if not line:
                raise ConnectionError(f"{self.name}: connection closed")
            msg = json.loads(line)
            if msg.get("id") == self.id:
                err = msg.get("error")
                if err:
                    if err.get("code") == EXCESSIVE_RESOURCE_USAGE:
                        raise ResourceLimit(f"{self.name}: {err.get('message')}")
                    raise RuntimeError(f"{self.name}: {method}: {err}")
                return msg["result"]

    def call_retry(self, method, params):
        """call(); on ElectrumX's cost limit (or a dropped connection) wait, reconnect, retry."""
        for attempt in range(1, self.args.retries + 1):
            try:
                return self.call(method, params)
            except (ResourceLimit, ConnectionError, OSError, socket.timeout) as e:
                if attempt == self.args.retries:
                    raise
                sys.stdout.write(f"\r\x1b[K  {e} -- waiting {self.args.backoff:g}s, then reconnecting (attempt {attempt + 1})\n")
                time.sleep(self.args.backoff)
                try:
                    self.connect()
                except Exception as e2:
                    print(f"  reconnect failed: {e2}")

    def headers_once(self, start: int, count: int) -> bytes:
        res = self.call("blockchain.block.headers", [start, count])
        raw = bytes.fromhex(res["hex"]) if "hex" in res else b"".join(bytes.fromhex(h) for h in res["headers"])
        if len(raw) != 80 * count:
            raise RuntimeError(f"{self.name}: asked {count} headers from {start}, got {len(raw) // 80}")
        return raw

    def header_once(self, height: int) -> bytes:
        return bytes.fromhex(self.call("blockchain.block.header", [height]))

    def tip(self) -> int:
        return self.call_retry("blockchain.headers.subscribe", [])["height"]

    def headers(self, start: int, count: int) -> bytes:
        res = self.call_retry("blockchain.block.headers", [start, count])
        raw = bytes.fromhex(res["hex"]) if "hex" in res else b"".join(bytes.fromhex(h) for h in res["headers"])
        if len(raw) != 80 * count:
            raise RuntimeError(f"{self.name}: asked {count} headers from {start}, got {len(raw) // 80}")
        return raw

    def header(self, height: int) -> bytes:
        return bytes.fromhex(self.call_retry("blockchain.block.header", [height]))


def short(name: str) -> str:
    return name.split(":")[0]


def from_servers(servers, cps, upto, args):
    """New checkpoints for chunk indexes len(cps)..upto-1.

    All servers download in parallel from a shared queue of chunks. ElectrumX limits the
    cost per client IP (-101 "excessive resource usage"); a server that hits it is paused
    (cool-down doubles each time) and its chunks go to the other servers. We only wait
    when every server is paused. The chain is then verified in order from the last trusted
    checkpoint; a chunk that does not link is re-downloaded from another server.
    """
    import queue, threading
    indexes = list(range(len(cps), upto))
    todo = queue.Queue()
    for index in indexes:
        todo.put(index)
    raw_by_index, src_by_index = {}, {}
    served = {s.name: 0 for s in servers}
    paused_until = {s.name: 0.0 for s in servers}
    cooldown = {s.name: args.backoff for s in servers}
    failures = {s.name: 0 for s in servers}
    lock = threading.Lock()

    def progress(note=""):
        with lock:
            parts = " ".join(f"{short(n)}={c}" for n, c in served.items())
            line = f"  {len(raw_by_index)}/{len(indexes)} chunks  {parts}"
            if note:
                line += f"  {note}"
            sys.stdout.write("\r\x1b[K" + line[:shutil.get_terminal_size((80, 20)).columns - 1])
            sys.stdout.flush()

    def log(msg):
        with lock:
            sys.stdout.write("\r\x1b[K" + msg + "\n")
            sys.stdout.flush()

    def pause(srv: Server, why: str):
        with lock:
            secs = cooldown[srv.name]
            paused_until[srv.name] = time.time() + secs
            cooldown[srv.name] = min(secs * 2, 3600)
        srv.close()
        log(f"  {srv.name}: {why} -- pausing it for {secs:g}s, other servers continue")

    def worker(srv: Server):
        if srv.f is None:  # (re)connect after a pause
            try:
                srv.connect()
            except ResourceLimit:
                pause(srv, "still rate-limited"); return
            except Exception as e:
                failures[srv.name] += 1; pause(srv, f"reconnect failed ({e})"); return
        while True:
            try:
                index = todo.get_nowait()
            except queue.Empty:
                return
            try:
                raw = srv.headers_once(index * CHUNK, CHUNK)
            except ResourceLimit:
                todo.put(index); pause(srv, "excessive resource usage"); return
            except Exception as e:
                todo.put(index); failures[srv.name] += 1; pause(srv, f"error ({e})"); return
            with lock:
                raw_by_index[index] = raw
                src_by_index[index] = srv
                served[srv.name] += 1
            progress()
            time.sleep(args.delay)

    started = time.time()
    while len(raw_by_index) < len(indexes):
        if time.time() - started > args.max_minutes * 60:
            sys.exit(f"\ngave up after {args.max_minutes} minutes -- not writing anything")
        now = time.time()
        ready = [s for s in servers if paused_until[s.name] <= now and failures[s.name] < args.retries]
        if not ready:
            if all(failures[s.name] >= args.retries for s in servers):
                sys.exit("\nall servers keep failing -- not writing anything")
            wake = min(paused_until[s.name] for s in servers if failures[s.name] < args.retries)
            progress(f"(all paused, {max(0, wake - now):.0f}s)")
            time.sleep(min(max(1.0, wake - now), 10))
            continue
        threads = [threading.Thread(target=worker, args=(s,), daemon=True) for s in ready]
        for t in threads: t.start()
        for t in threads: t.join()
    progress(); print()

    # verify the chain, in order, from the last trusted checkpoint
    prev = cps[-1][0]
    new = []
    for index in indexes:
        tried = set()
        while True:
            raw, srv = raw_by_index[index], src_by_index[index]
            p, ok = prev, True
            for i in range(CHUNK):
                h = raw[i * 80:(i + 1) * 80]
                if h[4:36][::-1].hex() != p:
                    ok = False
                    break
                p = scrypt_hash(h)
            if ok:
                break
            tried.add(srv.name)
            log(f"  chunk {index} from {srv.name} does not link to the previous block -- re-downloading")
            others = [s for s in servers if s.name not in tried]
            if not others:
                sys.exit(f"no server provides a valid chunk {index} -- not writing anything")
            if others[0].f is None:
                others[0].connect()
            raw_by_index[index], src_by_index[index] = others[0].headers(index * CHUNK, CHUNK), others[0]
        prev = p
        bits = int.from_bytes(raw[-80 + 72:-80 + 76], "little")
        new.append([prev, bits_to_target(bits)])
    print(f"  all {len(new)} chunks link up from block {len(cps) * CHUNK - 1} to {upto * CHUNK - 1}")

    # cross-check: the chain above is hash-linked from the trusted anchor, so a server that
    # has the same hash at the NEWEST checkpoint has the identical chain below it.
    last_height = upto * CHUNK - 1
    for srv in servers:
        got = None
        for attempt in range(args.retries):
            try:
                if srv.f is None:
                    srv.connect()
                got = scrypt_hash(srv.header_once(last_height))
                break
            except ResourceLimit:
                wait = max(args.backoff, paused_until[srv.name] - time.time())
                print(f"  {srv.name}: rate-limited, retrying the cross-check in {wait:.0f}s")
                srv.close(); time.sleep(wait)
            except Exception as e:
                print(f"  {srv.name}: {e} -- retrying in {args.backoff:g}s")
                srv.close(); time.sleep(args.backoff)
        if got is None:
            sys.exit(f"{srv.name}: could not cross-check -- not writing anything")
        if got != new[-1][0]:
            sys.exit(f"{srv.name} disagrees at block {last_height}: {got} != {new[-1][0]} -- not writing anything")
        print(f"  {srv.name}: agrees (block {last_height} = {got[:16]}...)")
    return new


def rpc(args, method, params):
    req = urllib.request.Request(f"http://127.0.0.1:{args.rpcport}/",
                                 json.dumps({"jsonrpc": "1.0", "id": "cp", "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{args.rpcuser}:{args.rpcpassword}".encode()).decode())
    res = json.loads(urllib.request.urlopen(req, timeout=60).read())
    if res.get("error"):
        raise RuntimeError(f"chesscoind {method}: {res['error']}")
    return res["result"]


def from_node(cps, upto, args):
    new = []
    if rpc(args, "getblockhash", [len(cps) * CHUNK - 1]) != cps[-1][0]:
        sys.exit("chesscoind disagrees with the last existing checkpoint -- not writing anything")
    for k in range(len(cps), upto):
        height = k * CHUNK + CHUNK - 1
        h = rpc(args, "getblockhash", [height])
        block = rpc(args, "getblock", [h])
        new.append([h, bits_to_target(int(block["bits"], 16))])
        sys.stdout.write(f"\r\x1b[K  [{k - len(cps) + 1}/{upto - len(cps)}] block {height}"); sys.stdout.flush()
    print()
    return new


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--file", default=DEFAULT_FILE)
    ap.add_argument("--servers", nargs="+", default=DEFAULT_SERVERS, help="host:port[:s|t]")
    ap.add_argument("--keep-back", type=int, default=1,
                    help="do not checkpoint the newest N complete chunks (reorg margin, default 1)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between chunk requests (default 1)")
    ap.add_argument("--backoff", type=float, default=120,
                    help="first pause (s) for a server after 'excessive resource usage'; doubles on repeat")
    ap.add_argument("--retries", type=int, default=10, help="give up on a server after this many errors")
    ap.add_argument("--max-minutes", type=float, default=120, help="overall time limit")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--from-node", action="store_true", help="read checkpoints from chesscoind RPC only")
    ap.add_argument("--rpcuser"); ap.add_argument("--rpcpassword"); ap.add_argument("--rpcport", default=8324, type=int)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    cps = json.load(open(args.file))
    print(f"{args.file}: {len(cps)} checkpoints, last block {len(cps) * CHUNK - 1}")
    if args.from_node:
        if not (args.rpcuser and args.rpcpassword):
            sys.exit("--from-node needs --rpcuser and --rpcpassword")
        tip = int(rpc(args, "getblockcount", []))
    else:
        servers = []
        for spec in args.servers:
            try:
                servers.append(Server(spec, args))
            except Exception as e:
                sys.exit(f"cannot use {spec}: {e}")
        tips = []
        for srv in servers:
            if srv.f is not None:
                try:
                    tips.append(srv.call("blockchain.headers.subscribe", [])["height"])
                except ResourceLimit:
                    srv.close()
        if not tips:
            sys.exit("all servers are rate-limited right now; try again in a few minutes")
        tip = min(tips)
    upto = (tip + 1) // CHUNK - args.keep_back
    if upto <= len(cps):
        print(f"nothing to add (tip {tip})"); return
    print(f"tip {tip}: adding checkpoints {len(cps)}..{upto - 1} (up to block {upto * CHUNK - 1})")
    new = from_node(cps, upto, args) if args.from_node else from_servers(servers, cps, upto, args)
    if args.rpcuser and not args.from_node:
        for k, (h, _t) in enumerate(new, start=len(cps)):
            if rpc(args, "getblockhash", [k * CHUNK + CHUNK - 1]) != h:
                sys.exit(f"chesscoind disagrees at block {k * CHUNK + CHUNK - 1} -- not writing anything")
        print(f"  chesscoind agrees on all {len(new)} new checkpoints")
    if args.dry_run:
        print("dry run: not writing"); return
    with open(args.file, "w") as f:
        json.dump(cps + new, f, indent=4)
        f.write("\n")
    print(f"wrote {len(cps) + len(new)} checkpoints (last block {(len(cps) + len(new)) * CHUNK - 1})")


if __name__ == "__main__":
    main()
