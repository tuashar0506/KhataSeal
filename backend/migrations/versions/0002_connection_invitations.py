"""Add single-use connection invitations without changing existing records."""
from alembic import op
from khata.database import ConnectionInvitation

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    ConnectionInvitation.__table__.create(op.get_bind(), checkfirst=True)


def downgrade():
    ConnectionInvitation.__table__.drop(op.get_bind(), checkfirst=True)
