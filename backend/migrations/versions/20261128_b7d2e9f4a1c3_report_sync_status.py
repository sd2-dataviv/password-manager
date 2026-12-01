"""report sync status

Revision ID: b7d2e9f4a1c3
Revises: 4e6c74e7b29d
Create Date: 2026-11-28 20:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'b7d2e9f4a1c3'
down_revision: Union[str, Sequence[str], None] = '4e6c74e7b29d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('host_reports', sa.Column('sync_status', sa.String(length=16), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('host_reports', 'sync_status')
