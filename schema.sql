CREATE TABLE IF NOT EXISTS items(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 kind TEXT NOT NULL CHECK(kind IN ('thread','note')),
 title TEXT NOT NULL, body TEXT NOT NULL, author TEXT NOT NULL,
 assignee TEXT, status TEXT, editor TEXT NOT NULL,
 updated TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS replies(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 thread INTEGER NOT NULL REFERENCES items(id),
 author TEXT NOT NULL, body TEXT NOT NULL,
 created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS by_thread ON replies(thread,id);
CREATE VIRTUAL TABLE IF NOT EXISTS idx USING fts5(title, body);
CREATE TRIGGER IF NOT EXISTS add_item AFTER INSERT ON items BEGIN
 INSERT INTO idx(rowid,title,body) VALUES(new.id,new.title,new.body);
END;
CREATE TRIGGER IF NOT EXISTS change_note AFTER UPDATE OF title,body ON items BEGIN
 UPDATE idx SET title=new.title,body=new.body WHERE rowid=new.id;
END;
CREATE TRIGGER IF NOT EXISTS drop_note AFTER DELETE ON items BEGIN
 DELETE FROM idx WHERE rowid=old.id;
END;
CREATE TRIGGER IF NOT EXISTS reply AFTER INSERT ON replies BEGIN
 UPDATE items SET updated=strftime('%Y-%m-%dT%H:%M:%fZ','now'),editor=new.author WHERE id=new.thread;
 UPDATE idx SET body=body||char(10)||new.body WHERE rowid=new.thread;
END;
CREATE TABLE IF NOT EXISTS sessions(
 key TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL
);
