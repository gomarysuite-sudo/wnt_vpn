"""Pin independent per-VPS Ed25519 public verification keys.

Revision ID: 0005_node_identities
Revises: 0004_agent_receipts
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_node_identities"
down_revision = "0004_agent_receipts"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "node_identities",
        sa.Column("server_id", sa.String(36),
                  sa.ForeignKey("servers.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("public_key_pem", sa.String(512), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False, unique=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("registered_at", sa.BigInteger(), nullable=False),
    )


def downgrade():
    raise RuntimeError("Removing pinned VPS identities weakens receipt authentication")
