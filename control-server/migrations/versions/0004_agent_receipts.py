"""Store per-revision signed observations only; never mark VPN access revoked.

Revision ID: 0004_agent_receipts
Revises: 0003_peer_intents
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_agent_receipts"
down_revision = "0003_peer_intents"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "agent_receipts",
        sa.Column("intent_id", sa.String(36),
                  sa.ForeignKey("peer_intents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("revision", sa.Integer(), primary_key=True),
        sa.Column("server_id", sa.String(36),
                  sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=False),
        sa.Column("receipt_sha256", sa.String(64), nullable=False, unique=True),
        sa.Column("result_status", sa.String(48), nullable=False),
        sa.Column("observed_at", sa.BigInteger(), nullable=False),
        sa.Column("imported_at", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_agent_receipts_server_id", "agent_receipts", ["server_id"])


def downgrade():
    raise RuntimeError("Removing agent receipt records may invalidate revocation audit evidence")
