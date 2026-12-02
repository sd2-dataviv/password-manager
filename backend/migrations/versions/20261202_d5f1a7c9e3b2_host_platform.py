"""host platform (Windows machines)

Revision ID: d5f1a7c9e3b2
Revises: c3a8f1d6e2b9
Create Date: 2026-12-02 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'd5f1a7c9e3b2'
down_revision: Union[str, Sequence[str], None] = 'c3a8f1d6e2b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('hosts', sa.Column('platform', sa.String(length=16), server_default='linux', nullable=False))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('hosts', 'platform')
