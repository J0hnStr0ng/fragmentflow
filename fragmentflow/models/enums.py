from enum import Enum


class FragmentType(str, Enum):
    EMAIL = "email"
    USERNAME = "username"
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    PGP_KEY = "pgp_key"
    PHONE = "phone"


class SourceType(str, Enum):
    HIBP = "hibp"
    PROXYNOVA = "proxynova"
    EMAILREP = "emailrep"
    HANDLE_CHECK = "handle_check"
    INFRA_RECON = "infra_recon"
    MANUAL = "manual"


class ConfidenceLevel(str, Enum):
    HIGH = "high"    # API confirmed, authenticated response
    MEDIUM = "medium"  # HTTP status inference, unauthenticated
    LOW = "low"      # DNS-only or indirect signal
