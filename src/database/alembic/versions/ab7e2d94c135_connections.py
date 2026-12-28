"""Programs that act for a person in an app, such as an assistant

Revision ID: ab7e2d94c135
Revises: a94c1e7d3b60
Create Date: 2026-12-28 23:00:00.000000

"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "ab7e2d94c135"
down_revision: Union[str, None] = "a94c1e7d3b60"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TIME = sa.DateTime(timezone=True)


def _base() -> list[sa.Column]:
    return [
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("created_at", TIME, nullable=False),
        sa.Column("updated_at", TIME, nullable=False),
        sa.Column("deleted_at", TIME, nullable=True),
        sa.PrimaryKeyConstraint("id"),
    ]


def _index(table: str, *columns: str, unique: bool = False) -> None:
    for column in columns:
        op.create_index(op.f(f"ix_{table}_{column}"), table, [column], unique=unique)


def upgrade() -> None:
    op.create_table(
        "connection_clients",
        sa.Column("public_id", sa.String(length=64), nullable=False),
        sa.Column("project", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("redirect_uris", sa.JSON(), nullable=False),
        *_base(),
    )
    _index("connection_clients", "id", "project")
    _index("connection_clients", "public_id", unique=True)
    op.create_table(
        "connections",
        sa.Column("project", sa.String(length=40), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("goes_to", sa.String(length=255), nullable=False),
        sa.Column("can_change", sa.Boolean(), nullable=False),
        sa.Column("session_version", sa.Integer(), nullable=False),
        sa.Column("access_hash", sa.String(length=64), nullable=False),
        sa.Column("access_ends_at", TIME, nullable=False),
        sa.Column("refresh_hash", sa.String(length=64), nullable=False),
        sa.Column("refresh_ends_at", TIME, nullable=False),
        sa.Column("old_refresh_hash", sa.String(length=64), nullable=True),
        sa.Column("renewed_at", TIME, nullable=True),
        sa.Column("used_at", TIME, nullable=True),
        *_base(),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["client_id"], ["connection_clients.id"], ondelete="CASCADE"
        ),
    )
    _index("connections", "id", "user_id", "client_id", "old_refresh_hash")
    _index("connections", "access_hash", "refresh_hash", unique=True)


def downgrade() -> None:
    op.drop_table("connections")
    op.drop_table("connection_clients")
