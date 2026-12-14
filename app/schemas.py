"""Request models. All are strict (unknown fields rejected) and length-bounded."""
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}")


class Strict(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


def _email(v: str) -> str:
    v = v.lower()
    if not EMAIL_RE.fullmatch(v):
        raise ValueError("Enter a valid email address.")
    return v


def _https(v: str) -> str:
    if v and not re.match(r"^https://", v, re.I):
        raise ValueError("URLs must use HTTPS.")
    return v


class RegisterIn(Strict):
    email: str = Field(min_length=5, max_length=254)
    name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=1, max_length=128)
    lang: Literal["ar", "en"] = "ar"
    _e = field_validator("email")(_email)


class LoginIn(Strict):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    _e = field_validator("email")(_email)


class ProfilePatch(Strict):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    lang: Literal["ar", "en"] | None = None


class DeleteAccountIn(Strict):
    password: str = Field(min_length=1, max_length=128)


class PhishingIn(Strict):
    text: str = Field(min_length=5, max_length=10000)


class UrlIn(Strict):
    url: str = Field(min_length=4, max_length=2000)


class ExposureIn(Strict):
    email: str = Field(min_length=5, max_length=254)
    _e = field_validator("email")(_email)


class AccountIn(Strict):
    platform: str = Field(min_length=2, max_length=40)
    label: str = Field(default="", max_length=60)
    mfa: Literal["none", "sms", "app", "passkey_or_key"]
    unique_password: bool
    password_manager: bool
    recovery_email_secured: bool
    recovery_phone_current: bool
    login_alerts: bool
    sessions_reviewed: bool
    third_party_reviewed: bool
    password_not_shared: bool
    unknown_devices: bool = False


class DeviceIn(Strict):
    source: Literal["manual", "android_agent"] = "manual"
    screen_lock: Literal["none", "pattern_or_short_pin", "strong_pin_or_password", "biometric"]
    os_patch_age_days: int | None = Field(default=None, ge=0, le=5000)
    os_supported: bool
    encryption: bool
    unknown_sources: bool
    rooted: bool
    scanner_enabled: bool
    backup_enabled: bool
    find_my_device: bool
    sideloaded_apps: int = Field(default=0, ge=0, le=500)
    risky_permission_apps: int = Field(default=0, ge=0, le=500)


class IdentityIn(Strict):
    display_name: str = Field(min_length=2, max_length=100)
    handles: dict[str, str] = Field(default_factory=dict)
    official_urls: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("handles")
    @classmethod
    def _handles(cls, v):
        if len(v) > 10:
            raise ValueError("At most 10 handles.")
        return {k.strip().lower()[:30]: h.strip()[:100] for k, h in v.items() if k.strip() and h.strip()}

    @field_validator("official_urls")
    @classmethod
    def _urls(cls, v):
        return [_https(u.strip()[:300]) for u in v if u.strip()]


class SuspectIn(Strict):
    identity_id: int
    platform: str = Field(min_length=2, max_length=30)
    handle: str = Field(default="", max_length=100)
    display_name: str = Field(default="", max_length=100)
    profile_url: str = Field(default="", max_length=300)
    bio: str = Field(default="", max_length=500)
    account_age_days: int | None = Field(default=None, ge=0, le=36500)
    uses_my_photo: bool = False
    user_confirmed_suspicious: bool = False
    # Optional signals supplied by the user only (no platform is queried)
    followers: int | None = Field(default=None, ge=0, le=50_000_000)
    claims_verified: bool = False
    asks_for_money_or_data: bool = False
    _u = field_validator("profile_url")(_https)


class CaseStatusIn(Strict):
    status: Literal["open", "reported", "resolved", "dismissed"]


class IncidentIn(Strict):
    type: Literal["account_takeover", "phishing_clicked", "credentials_leaked",
                  "device_lost", "impersonation", "financial_fraud"]
    platform: str = Field(default="", max_length=60)
    notes: str = Field(default="", max_length=500)


class StepIn(Strict):
    step: str = Field(min_length=2, max_length=40)
    done: bool = True


class AnswerIn(Strict):
    scenario_id: str = Field(min_length=3, max_length=8)
    decision: Literal["phishing", "legitimate"]


class UserPatchIn(Strict):
    is_active: bool


class FeedbackPreviewIn(Strict):
    text: str = Field(min_length=5, max_length=10000)


class FeedbackIn(Strict):
    text: str = Field(min_length=5, max_length=10000)
    user_label: Literal["phishing", "legitimate"]
    consent: bool


class FeedbackReviewIn(Strict):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=300)
