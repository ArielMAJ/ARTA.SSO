from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from src.database.models.model_base import ModelBase


class Passkey(ModelBase):
    """
    A face, a finger or the code of a device that opens the account of an app. Only the
    public half of its key is here, which opens nothing. The other never leaves the person.
    """

    __tablename__ = "passkeys"
    __table_args__ = (
        UniqueConstraint("app_id", "credential_id", name="uq_passkeys_app_credential"),
    )

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    app_id: Mapped[int] = mapped_column(
        ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
    )
    """The one of the user, here for the database to guarantee that there is only one"""
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    uses: Mapped[int] = mapped_column(BigInteger, nullable=False)
    """What the device counted. One that goes back is of a copy. Many always say zero"""
    transports: Mapped[str] = mapped_column(String(100), nullable=False)
    """How the browser reaches it, separated by commas"""
    device: Mapped[str | None] = mapped_column(String(200), nullable=True)
    """Where it was made. None when it was in another one, such as with a phone"""
    is_synced: Mapped[bool] = mapped_column(nullable=False)
    """If iCloud, Google or another one takes it to the other devices of the person"""
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
