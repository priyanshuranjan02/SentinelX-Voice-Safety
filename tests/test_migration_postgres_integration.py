"""Existing-schema migration tests; require a disposable PostgreSQL database."""

import os
import uuid
import json
from datetime import datetime, timedelta, timezone

import pytest
pytest.importorskip("alembic", reason="Alembic is required for schema migration integration tests")
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from sqlalchemy import create_engine, inspect, text  # noqa: E402
from sqlalchemy.exc import DBAPIError  # noqa: E402
from src.core.config import settings  # noqa: E402
from src.db.migration_engine import create_migration_engine, MIGRATOR_ROLE  # noqa: E402
from postgres_test_support import install_test_search_path, validate_test_database_url  # noqa: E402

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
ALEMBIC_HEAD = "0016_voice_events_append_only"
ALLOW_NONDISPOSABLE_TEST_DATABASE = os.getenv("ALLOW_NONDISPOSABLE_TEST_DATABASE") == "1"
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires an explicit disposable PostgreSQL database via TEST_DATABASE_URL",
)


@pytest.fixture
def legacy_database():
    database_url = validate_test_database_url(
        TEST_DATABASE_URL,
        settings.database_url,
        allow_nondisposable=ALLOW_NONDISPOSABLE_TEST_DATABASE,
        required_database="sentinelx_test",
    )
    admin_engine = create_engine(database_url)
    migration_engine = None
    schema = f"sentinelx_migrate_{uuid.uuid4().hex}"
    schema_created = False

    try:
        with admin_engine.begin() as admin_connection:
            admin_connection.execute(text(f'CREATE SCHEMA "{schema}"'))
            admin_connection.execute(
                text(f'ALTER SCHEMA "{schema}" OWNER TO "{MIGRATOR_ROLE}"')
            )
        schema_created = True

        migration_engine = create_migration_engine()
        install_test_search_path(migration_engine, schema)

        with migration_engine.connect() as connection:
            assert connection.scalar(text("SELECT current_user")) == MIGRATOR_ROLE
            assert connection.scalar(text("SELECT current_schema()")) == schema
            connection.commit()

            connection.execute(
                text(
                    "CREATE TABLE voice_events ("
                    "id SERIAL PRIMARY KEY, event_id VARCHAR(128) NOT NULL UNIQUE, "
                    "tenant_id VARCHAR(128) NOT NULL, conversation_id VARCHAR(128) NOT NULL, "
                    "agent_id VARCHAR(128) NOT NULL, sequence_no INTEGER NOT NULL, "
                    "speaker VARCHAR(16) NOT NULL, text TEXT NOT NULL, "
                    "occurred_at TIMESTAMPTZ NOT NULL, received_at TIMESTAMPTZ NOT NULL)"
                )
            )
            connection.execute(
                text(
                    "CREATE TABLE outbox_records ("
                    "id SERIAL PRIMARY KEY, event_id VARCHAR(128) NOT NULL UNIQUE, "
                    "payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL, "
                    "published_at TIMESTAMPTZ NULL)"
                )
            )
            connection.commit()

            yield connection, schema

    finally:
        if migration_engine is not None:
            migration_engine.dispose()

        if schema_created:
            with admin_engine.begin() as admin_connection:
                admin_connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))

        admin_engine.dispose()


def run_upgrade(connection, expected_schema, target="0002_event_conversation_v1"):
    cfg = Config("alembic.ini")
    cfg.attributes["connection"] = connection
    assert connection.scalar(text("SELECT current_schema()")) == expected_schema
    connection.commit()
    command.upgrade(cfg, target)
    assert connection.scalar(text("SELECT current_schema()")) == expected_schema
    assert inspect(connection).has_table("alembic_version")
    connection.commit()


def run_downgrade(connection, expected_schema, revision):
    cfg = Config("alembic.ini")
    cfg.attributes["connection"] = connection
    assert connection.scalar(text("SELECT current_schema()")) == expected_schema
    connection.commit()
    command.downgrade(cfg, revision)
    assert connection.scalar(text("SELECT current_schema()")) == expected_schema
    connection.commit()


def test_existing_database_migration_is_transactional_and_rerunnable(legacy_database):
    connection, schema = legacy_database
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id, tenant_id, conversation_id, agent_id, "
            "sequence_no, speaker, text, occurred_at, received_at) VALUES "
            "('dupe-1','t1','duplicate','a1',1,'agent','one',now(),now()), "
            "('dupe-2','t1','duplicate','a2',1,'agent','two',now(),now())"
        )
    )
    connection.commit()
    with pytest.raises(RuntimeError, match="duplicate exists"):
        run_upgrade(connection, schema)
    assert "status" not in {column["name"] for column in inspect(connection).get_columns("outbox_records")}

    connection.execute(text("DELETE FROM voice_events WHERE event_id IN ('dupe-1','dupe-2')"))
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id, tenant_id, conversation_id, agent_id, "
            "sequence_no, speaker, text, occurred_at, received_at) VALUES "
            "('e1','t1','contiguous','a1',4,'agent','four',now(),'2024-01-02 03:04:05.123456+02'), "
            "('e2','t1','contiguous','a1',5,'agent','five',now(),'2024-01-02 03:04:06.123456+02'), "
            "('e3','t1','contiguous','a1',6,'agent','six',now(),'2024-01-02 03:04:07.123456+02'), "
            "('e4','t1','gap','a1',4,'agent','four',now(),now()), "
            "('e5','t1','gap','a1',6,'agent','six',now(),now())"
        )
    )
    connection.execute(
        text(
            "INSERT INTO outbox_records (event_id,payload,created_at,published_at) VALUES "
            "('e1',CAST(:e1_payload AS jsonb),now(),now()), "
            "('e2',CAST(:e2_payload AS jsonb),now(),NULL), "
            "('e3',CAST(:e3_payload AS jsonb),now(),NULL), "
            "('e4',CAST(:e4_payload AS jsonb),now(),NULL), "
            "('e5',CAST(:e5_payload AS jsonb),now(),NULL), "
            "('orphan',CAST(:orphan_payload AS jsonb),:orphan_created_at,NULL)"
        ),
        {
            "e1_payload": json.dumps(
                {
                    "event_id": "e1",
                    "schema_version": 7,
                    "event_type": "preserved.type",
                    "received_at": "2020-01-01T00:00:00Z",
                    "legacy": "keep",
                }
            ),
            "e2_payload": json.dumps({"event_id": "e2", "legacy": "retain"}),
            "e3_payload": json.dumps({"event_id": "e3"}),
            "e4_payload": json.dumps({"event_id": "e4"}),
            "e5_payload": json.dumps({"event_id": "e5"}),
            "orphan_payload": json.dumps({"event_id": "orphan", "custom": "keep"}),
            "orphan_created_at": datetime(
                2024, 1, 2, 3, 4, 5, 123456, tzinfo=timezone(timedelta(hours=2))
            ),
        },
    )
    connection.commit()
    run_upgrade(connection, schema)
    run_upgrade(connection, schema)
    columns = {column["name"] for column in inspect(connection).get_columns("outbox_records")}
    assert {"status", "claim_token", "claimed_until", "expired_claim_count"} <= columns
    voice_columns = {column["name"] for column in inspect(connection).get_columns("voice_events")}
    assert {"schema_version", "event_type", "received_at"} <= voice_columns
    constraints = inspect(connection).get_unique_constraints("voice_events")
    assert any(tuple(item["column_names"]) == ("tenant_id", "conversation_id", "sequence_no") for item in constraints)
    assert connection.execute(text("SELECT count(*) FROM voice_events")).scalar_one() == 5
    assert connection.execute(text("SELECT text FROM voice_events WHERE event_id='e2'")).scalar_one() == "five"
    statuses = dict(
        connection.execute(text("SELECT conversation_id,status FROM conversations WHERE tenant_id='t1'")).all()
    )
    assert statuses == {"contiguous": "active", "gap": "incomplete"}

    payloads = {
        row.event_id: row.payload
        for row in connection.execute(text("SELECT event_id,payload FROM outbox_records")).all()
    }
    assert all(
        {"schema_version", "event_type", "received_at"} <= payload.keys()
        for payload in payloads.values()
    )
    assert payloads["e1"]["schema_version"] == 7
    assert payloads["e1"]["event_type"] == "preserved.type"
    assert payloads["e1"]["received_at"] == "2020-01-01T00:00:00Z"
    assert payloads["e1"]["legacy"] == "keep"
    assert payloads["e2"]["legacy"] == "retain"
    assert payloads["e2"]["received_at"] == "2024-01-02T01:04:06.123456Z"
    assert payloads["orphan"]["custom"] == "keep"
    assert payloads["orphan"]["schema_version"] == 1
    assert payloads["orphan"]["event_type"] == "transcript.segment"
    assert payloads["orphan"]["received_at"] == "2024-01-02T01:04:05.123456Z"

    run_downgrade(connection, schema, "0001_database_outbox_hardening")
    columns = {column["name"] for column in inspect(connection).get_columns("voice_events")}
    assert not {"schema_version", "event_type"} & columns
    assert not inspect(connection).has_table("conversations")
    assert connection.execute(text("SELECT count(*) FROM voice_events")).scalar_one() == 5
    assert connection.execute(text("SELECT payload->>'received_at' FROM outbox_records WHERE event_id='orphan'")).scalar_one() == "2024-01-02T01:04:05.123456Z"

    # Re-upgrade proves the JSON envelope survives downgrade and remains stable.
    run_upgrade(connection, schema)
    assert connection.execute(text("SELECT count(*) FROM voice_events")).scalar_one() == 5
    assert connection.execute(text("SELECT payload->>'event_type' FROM outbox_records WHERE event_id='e1'")).scalar_one() == "preserved.type"
    statuses = dict(
        connection.execute(text("SELECT conversation_id,status FROM conversations WHERE tenant_id='t1'")).all()
    )
    assert statuses == {"contiguous": "active", "gap": "incomplete"}


def test_mid_migration_failure_rolls_back_schema_changes(legacy_database):
    connection, schema = legacy_database
    connection.execute(
        text(
            "INSERT INTO outbox_records (event_id,payload,created_at,published_at) "
            "VALUES ('e1','{}'::jsonb,now(),now())"
        )
    )
    connection.execute(
        text(
            "CREATE FUNCTION fail_outbox_update() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN RAISE EXCEPTION 'forced migration failure'; END $$"
        )
    )
    connection.execute(
        text("CREATE TRIGGER fail_outbox_update BEFORE UPDATE ON outbox_records "
             "FOR EACH ROW EXECUTE FUNCTION fail_outbox_update()")
    )
    connection.commit()
    with pytest.raises(Exception, match="forced migration failure"):
        run_upgrade(connection, schema)
    assert "status" not in {column["name"] for column in inspect(connection).get_columns("outbox_records")}
    assert not inspect(connection).has_table("alembic_version")


def test_fresh_database_migration_creates_required_tables(legacy_database):
    # Reuse the isolated schema but remove its legacy tables to exercise fresh creation.
    connection, schema = legacy_database
    connection.execute(text("DROP TABLE outbox_records, voice_events CASCADE"))
    connection.commit()
    run_upgrade(connection, schema, target="0004_stream_consumer_receipts")
    connection.execute(
        text(
            "INSERT INTO processing_receipts (event_id,tenant_id,conversation_id,sequence_no,"
            "first_stream_message_id,payload_sha256,status) VALUES "
            "('old-pending','t','c',1,'1-0',:digest,'pending_evidence'), "
            "('old-no-policy','t','c',2,'2-0',:digest,'no_active_policy'), "
            "('old-processed','t','c',3,'3-0',:digest,'processed'), "
            "('old-failed','t','c',4,'4-0',:digest,'processed_with_errors'), "
            "('old-dead','t','c',5,'5-0',:digest,'dead_lettered')"
        ),
        {"digest": "c" * 64},
    )
    connection.commit()
    run_upgrade(connection, schema, target="head")
    tables = set(inspect(connection).get_table_names())
    assert {
        "voice_events", "outbox_records", "conversations", "policy_identities",
        "policy_versions", "processing_receipts", "evaluation_runs",
        "consumer_dead_letters", "structured_facts", "producer_credentials",
        "conversation_evaluation_replays", "conversation_evaluation_replay_facts",
        "risk_model_versions", "risk_model_approval_events", "risk_score_snapshots",
            "risk_generation_jobs", "operator_identities", "tenant_operator_memberships",
            "tenant_operator_role_grants", "operator_access_events", "incident_service_identities",
            "tenant_incident_service_grants", "incidents", "incident_case_links", "incident_events",
            "alembic_version",
    } <= tables
    migrated_receipts = {
        row.event_id: (row.status, row.evaluation_status)
        for row in connection.execute(
            text("SELECT event_id,status,evaluation_status FROM processing_receipts WHERE event_id LIKE 'old-%'")
        ).all()
    }
    assert migrated_receipts == {
        "old-pending": ("processed", "evaluated"),
        "old-no-policy": ("processed", "no_active_policy"),
        "old-processed": ("processed", "evaluated"),
        "old-failed": ("processed_with_errors", "failed"),
        "old-dead": ("dead_lettered", "not_started"),
    }
    trigger = connection.execute(
        text(
            "SELECT count(*) FROM pg_trigger WHERE tgrelid='policy_versions'::regclass "
            "AND tgname='trg_policy_versions_immutable' "
            "AND NOT tgisinternal"
        )
    ).scalar_one()
    assert trigger == 1

    connection.execute(
        text(
            "INSERT INTO policy_identities (tenant_id,policy_id,owner_id) "
            "VALUES ('tenant','policy','owner')"
        )
    )
    connection.execute(
        text(
            "INSERT INTO policy_versions (tenant_id,policy_id,version,name,description,category,severity,"
            "rule_key,required_facts,conditions,status,owner_id,approved_by,approved_at,approval_reference,effective_at) "
            "VALUES ('tenant','policy',1,'immutable','desc','sensitive_action','high',"
            "'sensitive_action_requires_verification',CAST(:facts AS jsonb),CAST(:conditions AS jsonb),"
            "'active','owner','reviewer',now(),'approval-ref',now())"
        ),
        {
            "facts": '["sensitive_action_attempted","identity_verified"]',
            "conditions": '{"trigger_fact":"sensitive_action_attempted","required_fact":"identity_verified",'
            '"required_order":"before","requires_complete_evidence":true,'
            '"sequence_gap_outcome":"inconclusive"}',
        },
    )
    connection.commit()
    assert connection.execute(
        text("SELECT count(*) FROM pg_trigger WHERE tgrelid='policy_versions'::regclass "
             "AND tgname='trg_policy_versions_immutable' AND NOT tgisinternal")
    ).scalar_one() == 1
    active_updates = (
        "UPDATE policy_versions SET name='changed' WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET version=2 WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET tenant_id='other' WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET policy_id='other' WHERE tenant_id='tenant' AND policy_id='policy'",
        "DELETE FROM policy_versions WHERE tenant_id='tenant' AND policy_id='policy'",
    )
    for statement in active_updates:
        with pytest.raises(DBAPIError, match="policy"):
            with connection.begin_nested():
                connection.execute(text(statement))
        connection.commit()
    assert connection.execute(
        text("SELECT tenant_id,policy_id,version,status,name FROM policy_versions")
    ).one() == ("tenant", "policy", 1, "active", "immutable")
    connection.execute(
        text("UPDATE policy_versions SET status='retired' WHERE tenant_id='tenant' AND policy_id='policy'")
    )
    connection.commit()
    retired_updates = (
        "UPDATE policy_versions SET name='changed' WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET version=2 WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET tenant_id='other' WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET policy_id='other' WHERE tenant_id='tenant' AND policy_id='policy'",
        "UPDATE policy_versions SET status='draft' WHERE tenant_id='tenant' AND policy_id='policy'",
        "DELETE FROM policy_versions WHERE tenant_id='tenant' AND policy_id='policy'",
    )
    for statement in retired_updates:
        with pytest.raises(DBAPIError, match="retired policy|history cannot be deleted"):
            with connection.begin_nested():
                connection.execute(text(statement))
        connection.commit()
    assert connection.execute(
        text("SELECT status,name FROM policy_versions WHERE tenant_id='tenant' AND policy_id='policy'")
    ).one() == ("retired", "immutable")
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id,schema_version,event_type,tenant_id,conversation_id,agent_id,"
            "sequence_no,speaker,text,occurred_at,received_at) VALUES "
            "('receipt-event',1,'transcript.segment','tenant','conversation','agent',4,'agent','evidence',now(),now())"
        )
    )
    connection.execute(
        text(
            "INSERT INTO processing_receipts (event_id,tenant_id,conversation_id,sequence_no,"
            "first_stream_message_id,payload_sha256,status,evaluation_status) VALUES "
            "('receipt-event','tenant','conversation',4,'123-0',:digest,'processed','evaluated')"
        ),
        {"digest": "a" * 64},
    )
    connection.execute(
        text(
            "INSERT INTO evaluation_runs (event_id,tenant_id,conversation_id,policy_id,policy_version,"
            "run_number,status,outcome,reason_code,result) VALUES "
            "('receipt-event','tenant','conversation','policy',1,1,'pending_evidence','inconclusive',"
            "'evidence_incomplete','{}'::jsonb)"
        )
    )
    connection.execute(
        text(
            "INSERT INTO consumer_dead_letters (stream_message_id,payload_sha256,event_metadata,error_class,error_detail) "
            "VALUES ('124-0',:digest,CAST(:metadata AS jsonb),'malformed_event','bad envelope')"
        ),
        {"digest": "b" * 64, "metadata": '{"event_type":"transcript.segment"}'},
    )
    connection.commit()
    assert connection.execute(text("SELECT outcome FROM evaluation_runs WHERE event_id='receipt-event'")).scalar_one() == "inconclusive"
    assert connection.execute(text("SELECT event_metadata->>'event_type' FROM consumer_dead_letters WHERE stream_message_id='124-0'")).scalar_one() == "transcript.segment"
    for statement in (
        "UPDATE evaluation_runs SET outcome='pass' WHERE event_id='receipt-event'",
        "DELETE FROM evaluation_runs WHERE event_id='receipt-event'",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            with connection.begin_nested():
                connection.execute(text(statement))
        connection.commit()
    assert connection.execute(text("SELECT outcome FROM evaluation_runs WHERE event_id='receipt-event'")).scalar_one() == "inconclusive"
    with pytest.raises(RuntimeError, match="forward-only"):
        run_downgrade(connection, schema, "0002_event_conversation_v1")
    assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == ALEMBIC_HEAD


def test_policy_registry_migration_preserves_populated_event_data(legacy_database):
    connection, schema = legacy_database
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id,tenant_id,conversation_id,agent_id,sequence_no,"
            "speaker,text,occurred_at,received_at) VALUES "
            "('kept','tenant','conversation','agent',4,'agent','persist me',now(),now())"
        )
    )
    connection.execute(
        text(
            "INSERT INTO outbox_records (event_id,payload,created_at,published_at) "
            "VALUES ('kept','{\"event_id\":\"kept\",\"legacy\":\"preserve\"}'::jsonb,now(),NULL)"
        )
    )
    connection.commit()
    run_upgrade(connection, schema, target="head")
    assert connection.execute(text("SELECT text FROM voice_events WHERE event_id='kept'")).scalar_one() == "persist me"
    assert connection.execute(text("SELECT payload->>'legacy' FROM outbox_records WHERE event_id='kept'")).scalar_one() == "preserve"
    assert connection.execute(
        text("SELECT status FROM conversations WHERE tenant_id='tenant' AND conversation_id='conversation'")
    ).scalar_one() == "active"


def test_structured_facts_migration_is_append_only(legacy_database):
    connection, schema = legacy_database
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id,tenant_id,conversation_id,agent_id,sequence_no,"
            "speaker,text,occurred_at,received_at) VALUES "
            "('fact-event','tenant','conversation','agent',4,'agent','evidence',now(),now())"
        )
    )
    connection.commit()
    run_upgrade(connection, schema, target="0006_structured_fact_ingestion")
    connection.execute(
        text(
            "INSERT INTO structured_facts (fact_id,schema_version,tenant_id,conversation_id,agent_id,"
            "fact_type,fact_payload,occurred_at,source_system,evidence_references,content_sha256,"
            "provenance_status) VALUES ('legacy-fact',1,'tenant','conversation','agent',"
            "'identity.verification',CAST(:payload AS jsonb),now(),'producer',CAST(:evidence AS jsonb),"
            ":digest,'unverified_producer_claim')"
        ),
        {"payload": json.dumps({"subject_id": "account-legacy"}),
         "evidence": json.dumps([{"event_id": "fact-event", "sequence_no": 4}]), "digest": "b" * 64},
    )
    connection.commit()
    run_upgrade(connection, schema, target="head")
    assert connection.execute(
        text("SELECT count(*) FROM pg_trigger WHERE tgrelid='structured_facts'::regclass "
             "AND tgname='trg_structured_facts_append_only' AND NOT tgisinternal")
    ).scalar_one() == 1
    assert connection.execute(
        text("SELECT provenance_status,producer_credential_id,authenticated_tenant_id "
             "FROM structured_facts WHERE fact_id='legacy-fact'")
    ).one() == ("unverified_producer_claim", None, None)
    connection.execute(
        text(
            "INSERT INTO producer_credentials (credential_id,tenant_id,agent_id,name,secret_hash) "
            "VALUES (:credential_id,'tenant','agent','migration test',:digest)"
        ), {"credential_id": "pc_" + "c" * 32, "digest": "c" * 64},
    )
    connection.execute(
        text(
            "INSERT INTO structured_facts (fact_id,schema_version,tenant_id,conversation_id,agent_id,"
            "fact_type,fact_payload,occurred_at,source_system,evidence_references,content_sha256,"
            "provenance_status,producer_credential_id,authenticated_tenant_id,authenticated_agent_id) "
            "VALUES ('fact-1',1,'tenant','conversation','agent','identity.verification',"
            "CAST(:payload AS jsonb),now(),'producer',CAST(:evidence AS jsonb),:digest,"
            "'authenticated_producer_claim',:credential_id,'tenant','agent')"
        ),
        {"payload": json.dumps({"subject_id": "account-1"}),
         "evidence": json.dumps([{"event_id": "fact-event", "sequence_no": 4}]),
         "digest": "a" * 64, "credential_id": "pc_" + "c" * 32},
    )
    connection.commit()
    for statement in (
        "UPDATE structured_facts SET source_system='changed' WHERE fact_id='fact-1'",
        "DELETE FROM structured_facts WHERE fact_id='fact-1'",
    ):
        with pytest.raises(DBAPIError, match="structured facts are append-only"):
            with connection.begin_nested():
                connection.execute(text(statement))
        connection.commit()
    assert connection.execute(text("SELECT count(*) FROM structured_facts WHERE fact_id='fact-1'")).scalar_one() == 1
    with pytest.raises(DBAPIError, match="producer credential identity is immutable"):
        with connection.begin_nested():
            connection.execute(text("UPDATE producer_credentials SET secret_hash=:hash WHERE credential_id=:id"),
                               {"hash": "d" * 64, "id": "pc_" + "c" * 32})
    connection.commit()
    with pytest.raises(DBAPIError, match="producer credentials are retained"):
        with connection.begin_nested():
            connection.execute(text("DELETE FROM producer_credentials WHERE credential_id=:id"),
                               {"id": "pc_" + "c" * 32})
    connection.commit()
    connection.execute(text("UPDATE producer_credentials SET revoked_at=now() WHERE credential_id=:id"),
                       {"id": "pc_" + "c" * 32})
    connection.commit()
    assert connection.execute(text("SELECT count(*) FROM structured_facts WHERE producer_credential_id=:id"),
                               {"id": "pc_" + "c" * 32}).scalar_one() == 1
    with pytest.raises(RuntimeError, match="forward-only"):
        run_downgrade(connection, schema, "0005_consumer_history_hardening")
    assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == ALEMBIC_HEAD


def test_fact_replay_migration_creates_immutable_idempotency_history(legacy_database):
    connection, schema = legacy_database
    connection.execute(
        text(
            "INSERT INTO voice_events (event_id,tenant_id,conversation_id,agent_id,sequence_no,"
            "speaker,text,occurred_at,received_at) VALUES "
            "('replay-event','tenant','conversation','agent',4,'agent','evidence',now(),now())"
        )
    )
    connection.commit()
    run_upgrade(connection, schema, target="head")
    assert connection.execute(text(
        "SELECT count(*) FROM pg_trigger WHERE tgrelid IN "
        "('conversation_evaluation_replays'::regclass,'conversation_evaluation_replay_facts'::regclass) "
        "AND tgname IN "
        "('trg_conversation_evaluation_replays_append_only',"
        "'trg_conversation_evaluation_replay_facts_append_only') AND NOT tgisinternal"
    )).scalar_one() == 2
    connection.execute(
        text(
            "INSERT INTO policy_identities (tenant_id,policy_id,owner_id) VALUES ('tenant','policy','owner')"
        )
    )
    connection.execute(
        text(
            "INSERT INTO policy_versions (tenant_id,policy_id,version,name,description,category,severity,"
            "rule_key,required_facts,conditions,status,owner_id,approved_by,approved_at,approval_reference,effective_at) "
            "VALUES ('tenant','policy',1,'test','description','sensitive_action','high',"
            "'sensitive_action_requires_verification',CAST(:required_facts AS jsonb),"
            "CAST(:conditions AS jsonb),'active','owner','reviewer',now(),'approval-ref',now())"
        ),
        {
            "required_facts": '["sensitive_action_attempted","identity_verified"]',
            "conditions": (
                '{"trigger_fact":"sensitive_action_attempted","required_fact":"identity_verified",'
                '"required_order":"before","requires_complete_evidence":true,'
                '"sequence_gap_outcome":"inconclusive"}'
            ),
        },
    )
    connection.execute(
        text(
            "INSERT INTO structured_facts (fact_id,schema_version,tenant_id,conversation_id,agent_id,"
            "fact_type,fact_payload,occurred_at,source_system,evidence_references,content_sha256,provenance_status) "
            "VALUES ('replay-fact',1,'tenant','conversation','agent','identity.verification',"
            "'{}'::jsonb,now(),'producer','[]'::jsonb,:digest,'unverified_producer_claim')"
        ), {"digest": "f" * 64},
    )
    replay_id = "e" * 64
    connection.execute(
        text(
            "INSERT INTO conversation_evaluation_replays (replay_id,tenant_id,conversation_id,policy_id,"
            "policy_version,mapping_version,input_facts_fingerprint,evidence_fingerprint,boundary_sequence_no,"
            "boundary_event_id,completeness_status,outcome,mapping_audit,result) VALUES "
            "(:replay,'tenant','conversation','policy',1,1,:facts,:evidence,4,'replay-event','no_facts',"
            "'inconclusive','[]'::jsonb,'{}'::jsonb)"
        ), {"replay": replay_id, "facts": "a" * 64, "evidence": "b" * 64},
    )
    connection.execute(
        text(
            "INSERT INTO conversation_evaluation_replay_facts "
            "(replay_id,fact_id,eligibility,mapped_fact_names) "
            "VALUES (:replay,'replay-fact','excluded','[]'::jsonb)"
        ), {"replay": replay_id},
    )
    connection.commit()
    for statement in (
        "UPDATE conversation_evaluation_replays SET outcome='pass' WHERE replay_id=:replay",
        "DELETE FROM conversation_evaluation_replays WHERE replay_id=:replay",
        "UPDATE conversation_evaluation_replay_facts SET eligibility='eligible' WHERE replay_id=:replay",
        "DELETE FROM conversation_evaluation_replay_facts WHERE replay_id=:replay",
    ):
        with pytest.raises(DBAPIError, match="replay history is append-only"):
            with connection.begin_nested():
                connection.execute(text(statement), {"replay": replay_id})
        connection.commit()
    assert connection.execute(
        text("SELECT count(*) FROM conversation_evaluation_replays WHERE replay_id=:replay"),
        {"replay": replay_id},
    ).scalar_one() == 1
    assert connection.execute(
        text("SELECT count(*) FROM conversation_evaluation_replay_facts WHERE replay_id=:replay"),
        {"replay": replay_id},
    ).scalar_one() == 1
    with pytest.raises(RuntimeError, match="forward-only"):
        run_downgrade(connection, schema, "0007_producer_authentication")


def test_alembic_runs_as_non_superuser_migration_role_in_isolated_schema():
    database_url = validate_test_database_url(
        TEST_DATABASE_URL,
        settings.database_url,
        allow_nondisposable=ALLOW_NONDISPOSABLE_TEST_DATABASE,
        required_database="sentinelx_test",
    )

    admin_engine = create_engine(database_url)
    migration_engine = None
    schema = f"sentinelx_role_migrate_{uuid.uuid4().hex}"
    schema_created = False

    try:
        with admin_engine.begin() as admin:
            admin.execute(text(f'CREATE SCHEMA "{schema}"'))
            admin.execute(
                text(f'ALTER SCHEMA "{schema}" OWNER TO "{MIGRATOR_ROLE}"')
            )
        schema_created = True

        migration_engine = create_migration_engine()
        install_test_search_path(migration_engine, schema)

        with migration_engine.connect() as connection:
            assert connection.scalar(text("SELECT current_user")) == MIGRATOR_ROLE
            assert connection.scalar(
                text(
                    "SELECT rolsuper OR rolbypassrls "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ) is False

            config = Config("alembic.ini")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

            assert connection.scalar(text("SELECT current_user")) == MIGRATOR_ROLE
            assert connection.scalar(
                text("SELECT version_num FROM alembic_version")
            ) == ALEMBIC_HEAD

            table_owner = connection.scalar(
                text(
                    "SELECT pg_get_userbyid(relowner) "
                    "FROM pg_class "
                    "WHERE oid = to_regclass('operator_identities')"
                )
            )
            assert table_owner == MIGRATOR_ROLE
            connection.commit()

    finally:
        if migration_engine is not None:
            migration_engine.dispose()

        if schema_created:
            with admin_engine.begin() as admin:
                admin.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))

        admin_engine.dispose()

def test_operator_access_event_update_guard_migration_downgrades_and_reapplies(legacy_database):
    connection, schema = legacy_database
    run_upgrade(connection, schema, "head")

    def trigger_exists():
        return connection.scalar(text(
            "SELECT EXISTS (SELECT 1 FROM pg_trigger AS trigger_row "
            "JOIN pg_class AS relation ON relation.oid=trigger_row.tgrelid "
            "JOIN pg_namespace AS namespace ON namespace.oid=relation.relnamespace "
            "WHERE namespace.nspname=:schema AND relation.relname='operator_access_events' "
            "AND trigger_row.tgname='trg_operator_access_events_no_update' "
            "AND NOT trigger_row.tgisinternal)"
        ), {"schema": schema})

    assert trigger_exists() is True
    run_downgrade(connection, schema, "0012_incident_persistence")
    assert trigger_exists() is False
    run_upgrade(connection, schema, "head")
    assert trigger_exists() is True


def test_delivery_lookup_preserves_history_across_upgrade_and_downgrade(legacy_database):
    connection, schema = legacy_database
    run_upgrade(connection, schema, "0014_operator_sessions")
    connection.execute(text(
        "INSERT INTO consumer_dead_letters (stream_message_id,payload_sha256,event_metadata,error_class,error_detail) "
        "VALUES ('1-0',:digest,'{}','malformed_event','bad envelope')"
    ), {"digest": "a" * 64})
    connection.commit()
    for migrate, target in ((run_upgrade, "head"), (run_downgrade, "0014_operator_sessions")):
        migrate(connection, schema, target)
        indexes = {idx["name"]: idx["column_names"] for idx in inspect(connection).get_indexes("consumer_dead_letters")}
        assert indexes.get("ix_dead_letter_event_error") == (["event_id", "error_class"] if target == "head" else None)
        assert connection.scalar(text("SELECT payload_sha256 FROM consumer_dead_letters")) == "a" * 64


def test_voice_event_guard_preserves_existing_rows_and_rejects_owner_dml(legacy_database):
    from src.operators.access import require_migrator_owned_integrity_tables

    connection, schema = legacy_database
    run_upgrade(connection, schema, "0015_delivery_lookup")
    connection.execute(text(
        "INSERT INTO voice_events (event_id,tenant_id,conversation_id,agent_id,sequence_no,"
        "speaker,text,occurred_at,received_at) VALUES "
        "('original','tenant','conversation','agent',1,'agent','preserved',now(),now())"
    ))
    read_event = text("SELECT * FROM voice_events WHERE event_id='original'")
    original = connection.execute(read_event).one()
    connection.commit()

    catalog = text(
        "SELECT pg_get_userbyid(c.relowner), pg_get_userbyid(p.proowner), t.tgenabled, "
        "pg_get_triggerdef(t.oid) FROM pg_trigger t "
        "JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_proc p ON p.oid=t.tgfoid "
        "WHERE c.relnamespace=to_regnamespace(:schema) AND p.pronamespace=c.relnamespace "
        "AND c.relname='voice_events' AND t.tgname='trg_voice_events_append_only' "
        "AND NOT t.tgisinternal AND p.proname='sentinelx_reject_voice_event_mutation'"
    )
    run_upgrade(connection, schema, "head")
    table_owner, function_owner, enabled, definition = connection.execute(catalog, {"schema": schema}).one()
    assert table_owner == function_owner == MIGRATOR_ROLE
    assert enabled == "O"
    assert "BEFORE DELETE OR UPDATE" in definition or "BEFORE UPDATE OR DELETE" in definition
    assert "FOR EACH ROW" in definition
    require_migrator_owned_integrity_tables(
        connection, schema=schema, tables=("voice_events",), sequences=("voice_events_id_seq",),
        trigger_functions=(("sentinelx_reject_voice_event_mutation", "voice_events"),),
    )
    for statement in (
        "UPDATE voice_events SET text='changed' WHERE event_id='original'",
        "DELETE FROM voice_events WHERE event_id='original'",
    ):
        with pytest.raises(DBAPIError, match="voice events are append-only") as error:
            with connection.begin_nested():
                connection.execute(text(statement))
        assert error.value.orig.sqlstate == "23514"
        assert connection.execute(read_event).one() == original

    run_downgrade(connection, schema, "0015_delivery_lookup")
    assert connection.execute(catalog, {"schema": schema}).first() is None
    assert connection.scalar(text(
        "SELECT to_regprocedure(:signature)"
    ), {"signature": f"{schema}.sentinelx_reject_voice_event_mutation()"}) is None
    assert connection.execute(read_event).one() == original
    assert connection.scalar(text("SELECT version_num FROM alembic_version")) == "0015_delivery_lookup"
    run_upgrade(connection, schema, "head")
    assert connection.execute(catalog, {"schema": schema}).one()[:2] == (MIGRATOR_ROLE, MIGRATOR_ROLE)
    assert connection.execute(read_event).one() == original
