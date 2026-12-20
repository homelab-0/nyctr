"""Versioned schema initialization. Future migrations must be explicit functions."""

import re

from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from .models import Base, SchemaVersion

CURRENT_SCHEMA_VERSION = 10

# Schema 2 adds access decisions, leases, guest control and generated insights.
_V2_TABLES = ("settings", "leases", "device_links", "guest_passes", "guest_actions", "sightings", "insights")
# Schema 4 adds the fact cache and the list of names Nyctr itself looked up.
_V4_TABLES = ("fact_cache", "own_lookups")
# Schema 6 adds the stored verdict on a blocked name.
_V6_TABLES = ("analyses",)
# Schema 7 adds the outbound notice outbox.
_V7_TABLES = ("notices",)
# Schema 9 adds the hourly statement quota. The request basis and the statement's device are columns.
_V9_TABLES = ("statement_quotas",)
# Schema 10 adds the saved-key table. Nothing that already exists is altered.
_V10_TABLES = ("secrets",)
_V2_COLUMNS = {
    "observations": ("reason_codes", "source_device_id"),
    "access_requests": ("risk_score", "risk_category", "risk_factors", "decided_by", "decision_note",
                        "integration_id"),
}


def _upgrade_to_2(connection):
    """Add schema-2 tables and nullable columns without rewriting or dropping existing rows."""
    dialect = connection.dialect
    existing = set(inspect(connection).get_table_names())
    Base.metadata.create_all(connection, tables=[Base.metadata.tables[name] for name in _V2_TABLES
                                                 if name not in existing])
    for table, names in _V2_COLUMNS.items():
        present = {column["name"] for column in inspect(connection).get_columns(table)}
        for name in names:
            if name not in present:
                column = Base.metadata.tables[table].columns[name]
                kind = column.type.compile(dialect=dialect)
                connection.execute(text(f'ALTER TABLE {table} ADD COLUMN {name} {kind}'))
    connection.execute(SchemaVersion.__table__.insert().values(version=2))


def _upgrade_to_3(connection):
    """Add the table of sign-in ties. Nothing that exists is altered, so every stored row stays as it was."""
    if "device_presence" not in inspect(connection).get_table_names():
        Base.metadata.create_all(connection, tables=[Base.metadata.tables["device_presence"]])
    connection.execute(SchemaVersion.__table__.insert().values(version=3))


def _upgrade_to_4(connection):
    """Add the fact cache and Nyctr's own lookup list. Nothing that exists is altered."""
    existing = set(inspect(connection).get_table_names())
    missing = [Base.metadata.tables[name] for name in _V4_TABLES if name not in existing]
    if missing:
        Base.metadata.create_all(connection, tables=missing)
    connection.execute(SchemaVersion.__table__.insert().values(version=4))


def _upgrade_to_5(connection):
    """Add the collection holder's id and heartbeat. Existing rows gain empty columns and stay as they were."""
    present = {column["name"] for column in inspect(connection).get_columns("integrations")}
    dialect = connection.dialect
    for name in ("sync_holder", "sync_heartbeat"):
        if name not in present:
            column = Base.metadata.tables["integrations"].columns[name]
            kind = column.type.compile(dialect=dialect)
            connection.execute(text(f"ALTER TABLE integrations ADD COLUMN {name} {kind}"))
    connection.execute(SchemaVersion.__table__.insert().values(version=5))


def _upgrade_to_6(connection):
    """Add the table of stored verdicts. Nothing that exists is altered, so every stored row stays as it was."""
    if "analyses" not in inspect(connection).get_table_names():
        Base.metadata.create_all(connection, tables=[Base.metadata.tables["analyses"]])
    connection.execute(SchemaVersion.__table__.insert().values(version=6))


def _upgrade_to_7(connection):
    """Add the notice outbox. Nothing that exists is altered, so every stored row stays as it was."""
    if "notices" not in inspect(connection).get_table_names():
        Base.metadata.create_all(connection, tables=[Base.metadata.tables["notices"]])
    connection.execute(SchemaVersion.__table__.insert().values(version=7))


def _upgrade_to_8(connection):
    """Add the analysis and its claim on a request. Existing rows gain empty columns and stay as they were."""
    present = {column["name"] for column in inspect(connection).get_columns("access_requests")}
    dialect = connection.dialect
    for name in ("analysis_id", "analysis_holder", "analysis_claimed_at"):
        if name not in present:
            column = Base.metadata.tables["access_requests"].columns[name]
            kind = column.type.compile(dialect=dialect)
            connection.execute(text(f"ALTER TABLE access_requests ADD COLUMN {name} {kind}"))
    connection.execute(SchemaVersion.__table__.insert().values(version=8))


def _add_request_column(connection, name: str) -> None:
    """Add one nullable column on access_requests. A column already there is left alone."""
    present = {column["name"] for column in inspect(connection).get_columns("access_requests")}
    if name in present:
        return
    column = Base.metadata.tables["access_requests"].columns[name]
    kind = column.type.compile(dialect=connection.dialect)
    connection.execute(text(f"ALTER TABLE access_requests ADD COLUMN {name} {kind}"))


def _quote_ident(name: str) -> str:
    """Quote a database identifier that came from the catalog, not from a caller."""
    return '"' + name.replace('"', '""') + '"'


def _ensure_statement_indexes(connection) -> None:
    """The two partial unique indexes, and the device id index an upgraded database would otherwise lack."""
    existing = {index["name"] for index in inspect(connection).get_indexes("access_requests")}
    if "ix_access_requests_device_id" not in existing:
        connection.execute(text(
            "CREATE INDEX IF NOT EXISTS ix_access_requests_device_id ON access_requests (device_id)"))
    if "uq_access_request_event" not in existing:
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_access_request_event ON access_requests "
            "(requester_id, block_id) WHERE device_id IS NULL"))
    if "uq_access_request_device_block" not in existing:
        connection.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_access_request_device_block ON access_requests "
            "(requester_id, device_id, block_id) WHERE device_id IS NOT NULL"))


def _postgres_access_requests(connection):
    """Oid and schema of the access_requests relation unqualified SQL would use.

    regclass follows search_path. A same-named table in another schema is a different relation.
    """
    row = connection.execute(text(
        "SELECT rel.oid AS oid, nsp.nspname AS schema_name "
        "FROM pg_class rel "
        "JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace "
        "WHERE rel.oid = 'access_requests'::regclass")).one()
    return int(row.oid), row.schema_name


def _drop_plain_event_unique(connection) -> None:
    """Drop a unique constraint or index on member and block that does not mention the device.

    The partial indexes that replace it name the device and are left in place.
    PostgreSQL scans and drops follow the one access_requests relation search_path names.
    Another schema keeps its own constraint and any index of the same name.
    """
    if connection.dialect.name == "postgresql":
        relation, schema_name = _postgres_access_requests(connection)
        schema = _quote_ident(schema_name)
        constraints = connection.execute(text(
            "SELECT con.conname FROM pg_constraint con "
            "WHERE con.conrelid = CAST(:relation AS oid) AND con.contype = 'u' "
            "AND pg_get_constraintdef(con.oid) ILIKE '%requester_id%' "
            "AND pg_get_constraintdef(con.oid) ILIKE '%block_id%' "
            "AND pg_get_constraintdef(con.oid) NOT ILIKE '%device_id%'"),
            {"relation": relation}).scalars()
        for name in constraints:
            connection.execute(text(
                f"ALTER TABLE {schema}.access_requests DROP CONSTRAINT {_quote_ident(name)}"))
        indexes = connection.execute(text(
            "SELECT indexrel.relname, pg_get_indexdef(indexrel.oid) "
            "FROM pg_index idx "
            "JOIN pg_class indexrel ON indexrel.oid = idx.indexrelid "
            "WHERE idx.indrelid = CAST(:relation AS oid) "
            "AND idx.indisunique AND NOT idx.indisprimary"),
            {"relation": relation}).all()
        for name, definition in indexes:
            folded = " ".join(definition.lower().split())
            if ("requester_id" in folded and "block_id" in folded and "device_id" not in folded
                    and " where " not in folded):
                connection.execute(text(f"DROP INDEX IF EXISTS {schema}.{_quote_ident(name)}"))
        return
    rows = connection.execute(text(
        "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'access_requests'")).all()
    for name, definition in rows:
        if not definition:
            continue
        folded = " ".join(definition.lower().split())
        if (folded.startswith("create unique index") and "requester_id" in folded and "block_id" in folded
                and "device_id" not in folded and " where " not in folded):
            connection.execute(text(f"DROP INDEX IF EXISTS {_quote_ident(name)}"))


def _sqlite_table_has_event_unique(connection) -> bool:
    """A schema 8 SQLite table keeps member and block unique inside the table itself."""
    definition = connection.execute(text(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'access_requests'")).scalar() or ""
    return "unique (requester_id, block_id)" in " ".join(definition.lower().split())


def _sqlite_rebuild_requests(connection) -> None:
    """Recreate access_requests from the current model and copy every existing column.

    SQLite cannot drop a UNIQUE written into the table. Named indexes are removed first so the
    new table can create them. The autoindex that belongs to the table constraint goes with the
    old table. Rows keep the values they had. A column this build adds stays empty.
    """
    named = connection.execute(text(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'access_requests' "
        "AND sql IS NOT NULL")).scalars()
    for name in list(named):
        connection.execute(text(f"DROP INDEX IF EXISTS {_quote_ident(name)}"))
    reflected = inspect(connection)
    old_columns = [column["name"] for column in reflected.get_columns("access_requests")]
    connection.execute(text("ALTER TABLE access_requests RENAME TO access_requests_schema8"))
    Base.metadata.tables["access_requests"].create(connection)
    reflected.clear_cache()
    shared = [name for name in old_columns
              if name in {column["name"] for column in reflected.get_columns("access_requests")}]
    listed = ", ".join(shared)
    connection.execute(text(
        f"INSERT INTO access_requests ({listed}) SELECT {listed} FROM access_requests_schema8"))
    connection.execute(text("DROP TABLE access_requests_schema8"))


def _ensure_statement_quotas(connection) -> None:
    """Add the hourly quota table in the same schema as access_requests.

    A same-named table earlier on search_path is not this one, and an unqualified create would
    land in that schema. One already beside access_requests is left alone.
    """
    if connection.dialect.name != "postgresql":
        if "statement_quotas" not in inspect(connection).get_table_names():
            Base.metadata.create_all(connection, tables=[Base.metadata.tables["statement_quotas"]])
        return
    schema_name = _postgres_access_requests(connection)[1]
    qualified = f"{_quote_ident(schema_name)}.statement_quotas"
    present = connection.execute(text("SELECT to_regclass(:qualified)"), {"qualified": qualified}).scalar()
    if present is not None:
        return
    previous = connection.execute(text("SELECT current_setting('search_path')")).scalar()
    connection.execute(
        text("SELECT set_config('search_path', :path, true)"), {"path": _quote_ident(schema_name)})
    try:
        Base.metadata.create_all(connection, tables=[Base.metadata.tables["statement_quotas"]])
    finally:
        connection.execute(text("SELECT set_config('search_path', :path, true)"), {"path": previous})


def _replace_request_uniqueness(connection) -> None:
    """Keep one event request per member and block, and one statement per member, device and block."""
    if connection.dialect.name == "sqlite" and _sqlite_table_has_event_unique(connection):
        _sqlite_rebuild_requests(connection)
        return
    _drop_plain_event_unique(connection)
    _ensure_statement_indexes(connection)


def _upgrade_to_10(connection):
    """Add secrets beside access_requests. A same-named table in an earlier schema is left alone."""
    if connection.dialect.name != "postgresql":
        if "secrets" not in inspect(connection).get_table_names():
            Base.metadata.create_all(connection, tables=[Base.metadata.tables["secrets"]])
    else:
        schema_name = _postgres_access_requests(connection)[1]
        qualified = f"{_quote_ident(schema_name)}.secrets"
        present = connection.execute(text("SELECT to_regclass(:qualified)"), {"qualified": qualified}).scalar()
        if present is None:
            previous = connection.execute(text("SELECT current_setting('search_path')")).scalar()
            connection.execute(
                text("SELECT set_config('search_path', :path, true)"), {"path": _quote_ident(schema_name)})
            try:
                Base.metadata.create_all(connection, tables=[Base.metadata.tables["secrets"]])
            finally:
                connection.execute(text("SELECT set_config('search_path', :path, true)"), {"path": previous})
    connection.execute(SchemaVersion.__table__.insert().values(version=10))


def _upgrade_to_9(connection):
    """Add the request basis, the statement's device and the hourly quota.

    Existing requests gain an empty basis and an empty device id and stay as they were.
    Schema 8 is unchanged by the upgrade that came before this one.
    """
    _add_request_column(connection, "basis")
    _add_request_column(connection, "device_id")
    _ensure_statement_quotas(connection)
    _replace_request_uniqueness(connection)
    connection.execute(SchemaVersion.__table__.insert().values(version=9))


# Statements that start a SQLite transaction. The driver's own mode covers the first four but not DDL.
_WRITES = {"INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP", "SAVEPOINT"}
_KEYWORD = re.compile(r"[A-Za-z]+")


def _starts_write(statement: str) -> bool:
    """True when the statement writes or changes the schema. An empty statement does neither.

    Leading whitespace and -- or /* */ comments are skipped in one pass, so the time is linear.
    """
    i, end = 0, len(statement)
    while i < end:
        if statement[i].isspace():
            i += 1
        elif statement.startswith("--", i):
            line = statement.find("\n", i)
            if line < 0:
                return False
            i = line + 1
        elif statement.startswith("/*", i):
            close = statement.find("*/", i + 2)
            if close < 0:
                return False
            i = close + 2
        else:
            break
    found = _KEYWORD.match(statement, i)
    return found is not None and found.group().upper() in _WRITES


def make_engine(database_url: str):
    """Create a pooled database engine with SQLite settings suitable for API tests.

    In-memory SQLite shares a connection across test threads; every SQLite
    connection enables foreign-key enforcement.
    """
    kwargs = {"pool_pre_ping": True}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in database_url:
            kwargs["poolclass"] = StaticPool
    engine = create_engine(database_url, **kwargs)
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def foreign_keys(connection, _record):
            """Enable SQLite referential-integrity checks, and take transaction control from the driver.

            With isolation_level None the driver never begins a transaction itself. The listener
            below does, so DDL is covered as well as data statements.
            """
            connection.isolation_level = None
            connection.execute("PRAGMA foreign_keys=ON")

        @event.listens_for(engine, "before_cursor_execute")
        def begin(connection, _cursor, statement, _parameters, _context, _many):
            """Begin before a statement that writes or changes the schema, as the driver does for data.

            Reads stay outside a transaction, so they hold no lock another session's write must wait
            for. A statement that writes or changes the schema opens one, and everything after it, up
            to the commit, is in that transaction. Nothing begins when one is already open.
            """
            raw = connection.connection.driver_connection
            if not raw.in_transaction and _starts_write(statement):
                raw.execute("BEGIN")
    return engine


def migrate(engine):
    """Create the current schema in an empty database or apply explicit upgrades in order.

    PostgreSQL advisory locking serializes initialization across replicas. Unknown
    schemas and versions newer than this build raise RuntimeError instead of being altered.
    """
    with engine.begin() as connection:
        if engine.dialect.name == "postgresql":
            # Serialize initial schema creation across API replicas.
            connection.execute(text("SELECT pg_advisory_xact_lock(73912801)"))
        tables = inspect(connection).get_table_names()
        if "schema_versions" not in tables:
            if tables:
                raise RuntimeError("Refusing to initialize a database with an unknown existing schema")
            Base.metadata.create_all(connection)
            for number in range(1, CURRENT_SCHEMA_VERSION + 1):
                connection.execute(SchemaVersion.__table__.insert().values(version=number))
        version = connection.execute(select(SchemaVersion.version).order_by(SchemaVersion.version.desc())).scalar()
        if version == 1:
            _upgrade_to_2(connection)
            version = 2
        if version == 2:
            _upgrade_to_3(connection)
            version = 3
        if version == 3:
            _upgrade_to_4(connection)
            version = 4
        if version == 4:
            _upgrade_to_5(connection)
            version = 5
        if version == 5:
            _upgrade_to_6(connection)
            version = 6
        if version == 6:
            _upgrade_to_7(connection)
            version = 7
        if version == 7:
            _upgrade_to_8(connection)
            version = 8
        if version == 8:
            _upgrade_to_9(connection)
            version = 9
        if version == 9:
            _upgrade_to_10(connection)
            version = 10
        if version != CURRENT_SCHEMA_VERSION:
            raise RuntimeError(f"Unsupported schema version {version}; expected {CURRENT_SCHEMA_VERSION}")


def session_factory(engine):
    """Build request-scoped sessions whose loaded values remain usable after commit."""
    return sessionmaker(bind=engine, expire_on_commit=False, class_=Session)
