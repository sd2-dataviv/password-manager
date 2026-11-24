"""platform users: WorkflowHub id, password fields optional

Revision ID: 7c1a2b3d4e5f
Revises: e4e4704e8b68
Create Date: 2026-11-24 16:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '7c1a2b3d4e5f'
down_revision: Union[str, Sequence[str], None] = 'e4e4704e8b68'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PASSWORD_COLUMNS = (
    ('kdf_salt', sa.String(length=64)),
    ('kdf_iterations', sa.Integer()),
    ('auth_hash', sa.String(length=255)),
    ('protected_vault_key', sa.Text()),
)


def upgrade() -> None:
    op.add_column('users', sa.Column('platform_id', sa.String(length=128), nullable=True))
    op.create_index(op.f('ix_users_platform_id'), 'users', ['platform_id'], unique=True)
    for name, type_ in _PASSWORD_COLUMNS:
        op.alter_column('users', name, existing_type=type_, nullable=True)


def downgrade() -> None:
    # Platform users have no password fields and can't survive the downgrade.
    op.execute('DELETE FROM users WHERE platform_id IS NOT NULL')
    for name, type_ in _PASSWORD_COLUMNS:
        op.alter_column('users', name, existing_type=type_, nullable=False)
    op.drop_index(op.f('ix_users_platform_id'), table_name='users')
    op.drop_column('users', 'platform_id')
