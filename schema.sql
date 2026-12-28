PRAGMA foreign_keys=ON;

CREATE TABLE interfaces (
    name TEXT PRIMARY KEY,
    address INTEGER NOT NULL CHECK (address BETWEEN 0 AND 4294967295)
) WITHOUT ROWID;

CREATE TABLE routes (
    network INTEGER NOT NULL CHECK (network BETWEEN 0 AND 4294967295),
    prefix INTEGER NOT NULL CHECK (prefix BETWEEN 0 AND 32),
    metric INTEGER NOT NULL DEFAULT 0 CHECK (metric>=0),
    egress TEXT NOT NULL REFERENCES interfaces(name),
    CHECK (network=(network & ((4294967295 << (32-prefix)) & 4294967295))),
    PRIMARY KEY (network, prefix, metric, egress)
) WITHOUT ROWID;
