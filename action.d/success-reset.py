# SPDX-License-Identifier: GPL-3.0-only
"""SSH success resets + persistent exact rolling counts, for Fail2Ban 1.0.2.

Loaded as a Python action in the existing sshd jail. Firewall actions stay with
Fail2Ban. Uses an internal filter hook; re-test before upgrading Fail2Ban.
"""

import hashlib
import ipaddress
import json
import os
import sqlite3
from threading import RLock

from fail2ban.server.action import ActionBase
from fail2ban.server.failmanager import FailManager, FailManagerEmpty
from fail2ban.server.filter import Filter
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import BanTicket, FailTicket


class PersistentFailures(FailManager):
    """Preserve FailManager's interface, storing individual dated events.

    Keeping inactive events until they expire also makes journal replay
    idempotent after a success or a ban. No changes to Fail2Ban's ban database.
    """

    def __init__(self, path, window, retries):
        super().__init__()
        self.setMaxTime(window)
        self.setMaxRetry(retries)
        self._lock = RLock()
        self._db = sqlite3.connect(path, timeout=10, check_same_thread=False)
        if path != ":memory:":
            os.chmod(path, 0o600)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS failures (
                    event TEXT PRIMARY KEY, ip TEXT NOT NULL,
                    ts REAL NOT NULL, weight INTEGER NOT NULL,
                    matches TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS failures_ip
                    ON failures(ip, active, ts);
                CREATE INDEX IF NOT EXISTS failures_time ON failures(ts);
                CREATE TABLE IF NOT EXISTS successes (
                    ip TEXT PRIMARY KEY, ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS success_events (
                    event TEXT PRIMARY KEY, ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS success_events_time
                    ON success_events(ts);
            """)
        self.cleanup(MyTime.time())

    @staticmethod
    def _ip(value):
        return str(ipaddress.ip_address(str(value)))

    def _cutoff(self):
        return MyTime.time() - self.getMaxTime()

    def _count(self, ip):
        row = self._db.execute(
            "SELECT COALESCE(SUM(weight),0) FROM failures "
            "WHERE ip=? AND active=1 AND ts>?", (ip, self._cutoff())
        ).fetchone()
        return row[0]

    def addFailure(self, ticket, count=1, observed=False):
        # Incremental-bantime observer events are not new login attempts.
        if observed or isinstance(ticket, BanTicket):
            return ticket.getRetry()
        ip = self._ip(ticket.getID())
        ts = ticket.getTime()
        matches = json.dumps(ticket.getMatches(), ensure_ascii=True, default=str)
        fingerprint = hashlib.sha256(
            json.dumps([ip, ts, matches]).encode("utf-8")
        ).hexdigest()
        with self._lock, self._db:
            success = self._db.execute(
                "SELECT ts FROM successes WHERE ip=?", (ip,)
            ).fetchone()
            # Some file date parsers have one-second resolution. A new failure
            # in the same second as a success must still count. Replayed old
            # failures in that second are caught by their event fingerprint.
            if ts <= self._cutoff() or (success and ts < success[0]):
                return self._count(ip)
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO failures(event,ip,ts,weight,matches) "
                "VALUES (?,?,?,?,?)", (fingerprint, ip, ts, max(1, count), matches)
            )
            if cursor.rowcount:
                self.setFailTotal(self.getFailTotal() + 1)
            return self._count(ip)

    def reset_on_success(self, ip, ts, event=None):
        """Reset past failures only, so replay cannot erase newer failures."""
        ip = self._ip(ip)
        if event is None:
            event = json.dumps([ip, ts])
        event = hashlib.sha256(event.encode("utf-8")).hexdigest()
        with self._lock, self._db:
            fresh = self._db.execute(
                "INSERT OR IGNORE INTO success_events(event,ts) VALUES (?,?)",
                (event, ts)
            ).rowcount
            if not fresh:
                return 0
            before = self._count(ip)
            self._db.execute(
                "INSERT INTO successes(ip,ts) VALUES (?,?) "
                "ON CONFLICT(ip) DO UPDATE SET ts=MAX(successes.ts,excluded.ts)",
                (ip, ts)
            )
            self._db.execute(
                "UPDATE failures SET active=0 WHERE ip=? AND ts<=?", (ip, ts)
            )
            return before - self._count(ip)

    def delFailure(self, fid):
        self.reset_on_success(fid, MyTime.time())

    def cleanup(self, now):
        with self._lock, self._db:
            cutoff = now - self.getMaxTime()
            self._db.execute("DELETE FROM failures WHERE ts<=?", (cutoff,))
            self._db.execute("DELETE FROM successes WHERE ts<=?", (cutoff,))
            self._db.execute("DELETE FROM success_events WHERE ts<=?", (cutoff,))

    def getFailCount(self):
        with self._lock:
            return tuple(self._db.execute(
                "SELECT COUNT(DISTINCT ip),COALESCE(SUM(weight),0) "
                "FROM failures WHERE active=1 AND ts>?", (self._cutoff(),)
            ).fetchone())

    def size(self):
        return self.getFailCount()[0]

    def count(self, ip):
        with self._lock:
            return self._count(self._ip(ip))

    def active_ips(self):
        with self._lock:
            return [row[0] for row in self._db.execute(
                "SELECT DISTINCT ip FROM failures WHERE active=1 AND ts>?",
                (self._cutoff(),)
            )]

    def toBan(self, fid=None):
        with self._lock, self._db:
            query = (
                "SELECT ip,SUM(weight),MAX(ts) FROM failures "
                "WHERE active=1 AND ts>?"
            )
            params = [self._cutoff()]
            if fid is not None:
                query += " AND ip=?"
                params.append(self._ip(fid))
            query += " GROUP BY ip HAVING SUM(weight)>=? ORDER BY MAX(ts) LIMIT 1"
            params.append(self.getMaxRetry())
            row = self._db.execute(query, params).fetchone()
            if row is None:
                raise FailManagerEmpty()
            ip, total, ts = row
            matches = []
            if self.maxMatches:
                for (encoded,) in reversed(list(self._db.execute(
                    "SELECT matches FROM failures WHERE ip=? AND active=1 "
                    "AND ts>? ORDER BY ts DESC LIMIT ?",
                    (ip, self._cutoff(), self.maxMatches)
                ))):
                    matches.extend(json.loads(encoded))
                matches = matches[-self.maxMatches:]
            ticket = FailTicket(ip, ts, matches=matches, data={"failures": total})
            ticket.setRetry(total)
            # Once a ticket is queued, existing bans are owned by Fail2Ban.
            self._db.execute(
                "UPDATE failures SET active=0 WHERE ip=? AND active=1", (ip,)
            )
            return ticket

    def close(self):
        with self._lock:
            self._db.close()


class Action(ActionBase):
    def __init__(self, jail, name, database="/var/lib/fail2ban/sshd-success-reset.sqlite3"):
        super().__init__(jail, name)
        core = jail.filter
        if getattr(core, "_success_reset_owner", None) is not None:
            raise RuntimeError("success-reset is already installed in this jail")
        self.database = database
        self._original_manager = core.failManager
        self._original_process = core.processLine
        self._manager = PersistentFailures(
            database, core.getFindTime(), core.getMaxRetry()
        )
        self._manager.maxMatches = self._original_manager.maxMatches
        self._success = Filter(None, useDns="no")
        self._prefix = None
        self._update_success_parser()
        # White-listed sources also stay ignored after a daemon restart.
        for ip in self._manager.active_ips():
            if core.inIgnoreIPList(ip):
                self._manager.delFailure(ip)
        self._hook = self._process_line
        core.failManager = self._manager
        core.processLine = self._hook
        core._success_reset_owner = self
        self._logSys.info(
            "[%s] success-reset enabled: window=%ss maxretry=%s database=%s",
            jail.name, core.getFindTime(), core.getMaxRetry(), database
        )

    def _update_success_parser(self):
        core = self._jail.filter
        prefix = core.prefRegex.getRegex() if core.prefRegex else None
        if prefix != self._prefix or not self._success.getFailRegex():
            self._success.prefRegex = prefix
            self._success.delFailRegex()
            self._success.addFailRegex(
                r"^Accepted \S+ for <F-USER>\S+</F-USER> from <HOST> "
                r"port \d+(?: ssh\d+)?(?:[: ].*)?$"
            )
            self._prefix = prefix
        self._success.setFindTime(core.getFindTime())
        self._success.inOperation = core.inOperation
        self._success.checkFindTime = core.checkFindTime

    def _process_line(self, line, date=None):
        failures = self._original_process(line, date)
        text = "".join(line) if isinstance(line, (tuple, list)) else line
        if "Accepted " not in text:
            return failures
        self._update_success_parser()
        accepted = self._success.processLine(line, date)
        for _, ip, ts, data in accepted:
            if self._jail.filter.inIgnoreIPList(ip):
                continue
            identity = json.dumps([str(ip), ts, data.get("matches", [])], default=str)
            removed = self._manager.reset_on_success(ip, ts, event=identity)
            self._logSys.info(
                "[%s] Successful login from %s: reset %s pending failures",
                self._jail.name, ip, removed
            )
        # Successful login wins over pending failure matches on this same line.
        # It does not unban a ticket that already reached maxretry.
        return [] if accepted else failures

    def reload(self, **kwargs):
        if kwargs.get("database", self.database) != self.database:
            raise RuntimeError("Changing the counter database requires a jail restart")
        self._update_success_parser()

    def clearAllParams(self):
        # Fail2Ban 1.0.2 marks Python actions for reload only when this method
        # exists. Keep persistent counters; jail parameters are set by core.
        pass

    def counters(self, ip=None):
        """Read-only inspection through fail2ban-client's Python-action API."""
        if ip is not None:
            return {"ip": str(ip), "failures": self._manager.count(ip)}
        return dict(zip(("ips", "failures"), self._manager.getFailCount()))

    def stop(self):
        core = self._jail.filter
        if getattr(core, "_success_reset_owner", None) is self:
            core.processLine = self._original_process
            core.failManager = self._original_manager
            del core._success_reset_owner
        self._manager.close()
