"""Line-delimited JSON control plane. Only an explicit start can activate macOS."""
import argparse
import asyncio
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

# Isolated Python (-I) intentionally excludes cwd and user site-packages.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from relay import Policy, PublicError, local_prefixes, relay, storage_directory, storage_file

HOST = Path("/Applications/Mitmproxy Redirector.app")
IDENT = "org.mitmproxy.macos-redirector"
TEAM = "S8XHQB96PW"
ARCHIVE_HASH = "4d74001deba4b866e9089a5d423adbcd9bf864dfdb1845706e912c5469d82209"
HOST_HASH = "f68c0232ff3d22f5b400fe1a1515af0b34bab6ec2a32554fdd46d11899cff978"
EXT_HASH = "7f7cfb631afb6f70a2a5a4ac22d69bd473e6c319de73a304edd23e6e1d3fce0a"
DISABLED_SPEC = "/dev/null/FlowMeter-No-Matching-App/"
QUOTA_READ_ERROR = "Не удалось прочитать данные о расходе квот. Проверьте доступ к хранилищу и повторите запуск."
START_ERROR = "macOS не запустила сетевое расширение. Проверьте разрешения и повторите."
SUBMISSION_TIMEOUT = 1.5
SUBMISSION_ERROR = "Сетевой модуль не принял новые правила. Включите модуль снова."


class SelectionUnavailable(Exception):
    """Keep control-channel failures out of rule validation errors."""


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def validate_host(host):
    extension = IDENT + ".network-extension"
    main = host / "Contents/MacOS/Mitmproxy Redirector"
    nested = host / "Contents/Library/SystemExtensions" / (extension + ".systemextension") / "Contents/MacOS" / extension
    requirement = f'=anchor apple generic and identifier "{IDENT}" and certificate leaf[subject.OU] = "{TEAM}"'
    if (host.is_symlink() or digest(main) != HOST_HASH or digest(nested) != EXT_HASH or
        subprocess.run(["/usr/bin/codesign","--verify","--deep","--strict","-R",requirement,str(host)],
                       capture_output=True, timeout=15).returncode):
        raise PublicError("Установленное расширение отличается от проверенной версии. Запуск отменён.")


def prepare_host():
    import mitmproxy_macos
    if not os.path.lexists(HOST):
        archive = Path(mitmproxy_macos.__file__).parent / "Mitmproxy Redirector.app.tar"
        if digest(archive) != ARCHIVE_HASH:
            raise PublicError("Проверка пакета сетевого расширения не пройдена.")
        # Stage a complete, verified bundle before making it visible under
        # /Applications. Refuse to overwrite any existing third-party bundle.
        with tempfile.TemporaryDirectory(prefix=".flowmeter-", dir=HOST.parent) as stage:
            with tarfile.open(archive) as tar:
                tar.extractall(stage, filter="data")
            staged = Path(stage) / HOST.name
            validate_host(staged)
            # renamex_np(RENAME_EXCL) atomically fails if another installer won.
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.renamex_np(os.fsencode(staged), os.fsencode(HOST), 4) != 0:
                raise OSError("Не удалось установить сетевое расширение.")
    validate_host(HOST)
    # The upstream automatic updater replaces bundles on mtime differences.
    # This application only uses the exact verified distribution.
    os.environ["MITMPROXY_KEEP_REDIRECTOR"] = "1"


def send(payload):
    print(json.dumps(payload, ensure_ascii=False, separators=(",",":")), flush=True)


class Control:
    def __init__(self, path):
        self.policy = Policy(path, self.rule_event)
        self.server = None
        self.start_task = None
        self.closed = asyncio.Event()
        self.stopping = False
        self.shutdown_failed = False
        self.release_task = None
        self.spec = None
        self.revision = None
        self.usage = {}

    def rule_event(self, payload):
        if payload.get("state") == "error":
            self.closed.set()
        if self.revision is not None and payload["event"] in {"flow", "usage"}:
            payload = {**payload, "revision": self.revision}
        send(payload)

    def status(self, state, message):
        send({"event":"status", "state":state, "message":message})

    async def control_worker(self, operation):
        try:
            await operation()
        except SelectionUnavailable:
            self.status("error", SUBMISSION_ERROR)
        except sqlite3.Error:
            self.status("error", QUOTA_READ_ERROR)
        finally:
            self.closed.set()

    def rules_submitted(self):
        if self.server is not None and self.revision is not None:
            # set_intercept queues the selection without an acknowledgement from macOS.
            send({"event":"rulesSubmitted","revision":self.revision})

    def sync_spec(self):
        if self.server is None:
            return
        selected = [r.path + "/" for r in self.policy.rules.values() if r.effective(time.time())]
        spec = ",".join(selected) or DISABLED_SPEC
        if spec != self.spec:
            try:
                self.server.set_intercept(spec)
            except Exception:
                raise SelectionUnavailable from None
            self.spec = spec

    async def release(self, server):
        async def disable():
            # A late authorization and an active session follow the same path.
            # This confirms the local write, not receipt by the extension.
            try:
                server.set_intercept(DISABLED_SPEC)
                await asyncio.wait_for(server.wait_submitted(), SUBMISSION_TIMEOUT)
            except Exception:
                self.shutdown_failed = True
            finally:
                server.close()

        if self.release_task is None:
            self.release_task = asyncio.create_task(disable())
        await asyncio.shield(self.release_task)

    def send_usage(self, force=False):
        for rule in self.policy.rules.values():
            if rule.quota is None:
                continue
            usage = self.policy.budget.current(rule)
            resets, used = usage.resets, usage.used
            if force or self.usage.get(rule.id) != (used, resets):
                self.usage[rule.id] = (used, resets)
                self.rule_event({"event":"usage", "id":rule.id, "used":used, "resetsAt":resets})

    async def open(self):
        server = None
        native_start_requested = False
        self.status("starting", "Подготавливаем сетевое расширение…")
        try:
            from mitmproxy_rs.local import start_local_redirector
            await asyncio.to_thread(prepare_host)
            if self.stopping:
                return
            async def tcp(stream):
                await relay(stream, self.policy, "tcp")
            async def udp(stream):
                await relay(stream, self.policy, "udp")
            self.status("starting", "Ожидаем разрешения macOS на сетевое расширение.")
            native_start_requested = True
            server = await start_local_redirector(tcp, udp)
            self.server = server
            if self.stopping:
                await self.release(server)
            else:
                self.sync_spec()
                self.status("active", "Сетевое расширение подключено.")
                self.rules_submitted()
            await server.wait_closed()
            if not self.stopping:
                self.shutdown_failed = True
                self.status("error", "Связь с сетевым расширением прервана.")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if native_start_requested:
                self.shutdown_failed = True
            if isinstance(exc, SelectionUnavailable):
                self.status("error", SUBMISSION_ERROR)
            elif isinstance(exc, PublicError):
                self.status("error", str(exc))
            else:
                self.status("error", "Связь с сетевым расширением прервана." if server is not None else START_ERROR)
        finally:
            if server is not None and not self.stopping:
                server.close()
            self.server = None
            self.spec = None
            self.start_task = None

    async def tick(self):
        rounds = 0
        while not self.closed.is_set():
            await asyncio.sleep(.8)
            if self.closed.is_set():
                break
            self.sync_spec()
            self.send_usage()
            rounds += 1
            if rounds % 15 == 0:
                self.policy.local = local_prefixes()

    async def commands(self):
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=2**20)
        transport, _ = await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        try:
            while line := await reader.readline():
                incoming_revision = None
                try:
                    cmd = json.loads(line)
                    op = cmd["op"]
                    if op == "stop": break
                    if op == "start":
                        if self.start_task is None:
                            self.start_task = asyncio.create_task(self.open())
                    elif op == "rules":
                        rev = cmd.get("revision")
                        incoming_revision = rev if type(rev) is int else None
                        if type(rev) is not int or not isinstance(cmd["rules"], list):
                            raise PublicError("Некорректная версия правил.")
                        if self.revision is None or rev >= self.revision:
                            # set_rules can immediately report a verdict for an
                            # already captured connection. Tag it with this edit.
                            previous = self.revision
                            self.revision = rev
                            try:
                                self.policy.set_rules(cmd["rules"])
                            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                                self.revision = previous
                                raise
                            self.sync_spec()
                            self.send_usage(force=True)
                        self.rules_submitted()
                    else: raise PublicError("Неизвестная команда управления.")
                except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as exc:
                    message = str(exc) if isinstance(exc, PublicError) else "Сетевой модуль отклонил правило."
                    error = {"event":"ruleError","message":message}
                    if incoming_revision is not None:
                        error["revision"] = incoming_revision
                    send(error)
        finally:
            transport.close()

    async def run(self):
        self.status("ready", "Управление сетью выключено.")
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(sig, self.closed.set)
        workers = [asyncio.create_task(self.control_worker(fn)) for fn in (self.commands, self.tick)]
        await self.closed.wait()
        self.stopping = True
        self.policy.stop()
        for worker in workers:
            worker.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        server = self.server
        if server:
            self.policy.set_rules([])
            await self.release(server)
        if self.start_task:
            # A native authorization may still be open. Its result has to be
            # observed before confirming that no redirector remains active.
            await asyncio.gather(self.start_task, return_exceptions=True)
        sessions = list(self.policy.live)
        for task in sessions:
            task.cancel()
        await asyncio.gather(*sessions, return_exceptions=True)
        self.policy.budget.db.close()
        if self.shutdown_failed:
            self.status("stopError", "Flow не подтвердил отключение ограничений. Запустите модуль и выключите его снова.")
        else:
            self.status("stopped", "Управление сетью выключено.")


@contextmanager
def state_lock(state):
    with ExitStack() as stack:
        try:
            parent = state.parent
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, directory)
            identity = os.fstat(directory)
            if not os.path.samestat(identity, storage_directory(parent)):
                raise sqlite3.DatabaseError
            path = state.with_suffix(".lock")
            if path == state:
                raise sqlite3.DatabaseError
            previous = storage_file(path)
            # Concurrent first launches must contend on the same inode.
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT
            lock = os.open(path.name, flags, 0o600, dir_fd=directory)
            stack.callback(os.close, lock)
            actual = os.fstat(lock)
            if previous and not os.path.samestat(previous, actual):
                raise sqlite3.DatabaseError
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise PublicError("Управление сетью уже запущено.") from None
            current = storage_file(path)
            if (not current or not os.path.samestat(actual, current)
                    or not os.path.samestat(identity, storage_directory(parent))
                    or stat.S_IMODE(current.st_mode) != 0o600 or current.st_size):
                raise sqlite3.DatabaseError
        except OSError:
            raise sqlite3.DatabaseError from None
        yield


def main(state):
    try:
        with state_lock(state):
            asyncio.run(Control(state).run())
        return
    except PublicError as error:
        message = str(error)
    except sqlite3.Error:
        message = QUOTA_READ_ERROR
    except BrokenPipeError:
        raise
    except Exception:
        message = START_ERROR
    send({"event":"status", "state":"error", "message":message})


if __name__ == "__main__":
    # Native libraries and asyncio diagnostics may include private paths.
    with open(os.devnull, "wb") as sink:
        os.dup2(sink.fileno(), 2)
    args = argparse.ArgumentParser()
    args.add_argument("--state", required=True, type=Path)
    os.umask(0o077)
    try:
        main(args.parse_args().state)
    except (BrokenPipeError, KeyboardInterrupt):
        pass
