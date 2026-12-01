"""platform roles: assigned passwords, passphrase-protected signing key, audit actor

Revision ID: c3a8f1d6e2b9
Revises: b7d2e9f4a1c3
Create Date: 2026-12-01 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = 'c3a8f1d6e2b9'
down_revision: Union[str, Sequence[str], None] = 'b7d2e9f4a1c3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('vault_items', sa.Column('assigned_by', sa.String(length=254), nullable=True))
    op.add_column('vault_items', sa.Column('assigned_ref', sa.String(length=128), nullable=True))
    op.create_index(op.f('ix_vault_items_assigned_ref'), 'vault_items', ['assigned_ref'], unique=False)
    op.add_column('admin_signing_keys', sa.Column('kdf_salt', sa.String(length=64), nullable=True))
    op.add_column('admin_signing_keys', sa.Column('kdf_iterations', sa.Integer(), nullable=True))
    op.add_column('audit_events', sa.Column('actor_email', sa.String(length=254), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column('audit_events', 'actor_email')
    op.drop_column('admin_signing_keys', 'kdf_iterations')
    op.drop_column('admin_signing_keys', 'kdf_salt')
    op.drop_index(op.f('ix_vault_items_assigned_ref'), table_name='vault_items')
    op.drop_column('vault_items', 'assigned_ref')
    op.drop_column('vault_items', 'assigned_by')
