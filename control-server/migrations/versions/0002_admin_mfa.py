"""Add administrator TOTP columns. Existing admins must enroll offline."""
from alembic import op
import sqlalchemy as sa

revision = "0002_admin_mfa"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

def upgrade():
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("totp_secret", sa.String(512), nullable=True))
        batch.add_column(sa.Column("totp_last_step", sa.BigInteger(), nullable=False, server_default="-1"))

def downgrade():
    raise RuntimeError("Downgrading would disable mandatory MFA; restore reviewed backup")
