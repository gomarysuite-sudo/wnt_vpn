"""Persist desired server P2P policy without claiming enforcement."""
from alembic import op
import sqlalchemy as sa

revision = "0006_p2p_policy"
down_revision = "0005_node_identities"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("servers", sa.Column("block_p2p", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("servers", sa.Column("p2p_revision", sa.Integer(), nullable=False, server_default="0"))

def downgrade():
    raise RuntimeError("Removing P2P policy may silently relax administrator restrictions")
