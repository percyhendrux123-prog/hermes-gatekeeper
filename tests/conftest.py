"""Keep tests off the real Messages database (--chat-id is resolved through chat.db)."""
import sqlite3

import pytest


@pytest.fixture(autouse=True)
def _fake_chat_db(tmp_path_factory, monkeypatch):
    from gatekeeper import approval
    db = tmp_path_factory.mktemp("chatdb") / "chat.db"
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
        CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT);
        CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
        INSERT INTO handle VALUES (1, '+15555550111');
        INSERT INTO chat VALUES (1, '+15555550111');
        INSERT INTO chat_handle_join VALUES (1, 1);
    """)
    con.commit()
    con.close()
    monkeypatch.setattr(approval, "CHAT_DB", str(db))
