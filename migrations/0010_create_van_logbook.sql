-- People who can appear as driver. An entry may belong to an account, but a
-- driver does not need one.
CREATE TABLE van_drivers (
    id       UUID PRIMARY KEY,
    name     TEXT NOT NULL,
    user_id  UUID UNIQUE REFERENCES van_users(id) ON DELETE SET NULL,
    active   BOOLEAN NOT NULL DEFAULT TRUE
);
INSERT INTO van_drivers (id, name, user_id) SELECT gen_random_uuid(), username, id FROM van_users;

CREATE TABLE van_trips (
    id          UUID PRIMARY KEY,
    driver_id   UUID NOT NULL REFERENCES van_drivers(id),
    started_at  TIMESTAMPTZ NOT NULL,
    ended_at    TIMESTAMPTZ CHECK (ended_at >= started_at),
    route       TEXT NOT NULL,
    km_start    INTEGER,
    km_end      INTEGER CHECK (km_end >= km_start),
    purpose     TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    entered_by  TEXT NOT NULL,
    entered_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_by  TEXT,
    deleted_at  TIMESTAMPTZ            -- deleted trips are hidden, not removed
);
CREATE INDEX van_trips_started_at ON van_trips (started_at);

-- What a trip looked like before each correction.
CREATE TABLE van_trip_versions (
    id           BIGSERIAL PRIMARY KEY,
    trip_id      UUID NOT NULL REFERENCES van_trips(id),
    driver_id    UUID NOT NULL REFERENCES van_drivers(id),
    started_at   TIMESTAMPTZ NOT NULL,
    ended_at     TIMESTAMPTZ,
    route        TEXT NOT NULL,
    km_start     INTEGER,
    km_end       INTEGER,
    purpose      TEXT NOT NULL,
    note         TEXT NOT NULL,
    replaced_by  TEXT NOT NULL,
    replaced_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX van_trip_versions_trip_id ON van_trip_versions (trip_id);
