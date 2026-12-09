"""Track desired WireGuard peer state; no server-side apply mechanism is implied."""
from alembic import op
import sqlalchemy as sa

revision = "0003_peer_intents"
down_revision = "0002_admin_mfa"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table(
        "peer_intents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("device_id", sa.String(36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("server_id", sa.String(36), sa.ForeignKey("servers.id", ondelete="CASCADE"), nullable=False),
        sa.Column("public_key", sa.String(44), nullable=False, unique=True),
        sa.Column("desired_action", sa.String(16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.UniqueConstraint("device_id", "server_id", name="uq_peer_device_server"),
    )
    op.create_index("ix_peer_intents_device_id", "peer_intents", ["device_id"])
    op.create_index("ix_peer_intents_server_id", "peer_intents", ["server_id"])

def downgrade():
    raise RuntimeError("Removing peer-intent records may lose required VPN revocations")
