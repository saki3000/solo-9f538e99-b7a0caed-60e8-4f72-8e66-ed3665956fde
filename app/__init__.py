"""Edge HTTPS root-rotation offline chain planner.

Package layout:
- ``schemas``   : FastAPI/Pydantic request and response models
- ``certstore`` : PEM parsing, certificate metadata and issuance-link graph
- ``openssl_verify`` : OpenSSL CLI verification of the exact deployed chain
- ``planner``   : byte-optimal ordered-chain search
- ``service``    : request orchestration and response assembly
- ``main``       : FastAPI application
"""

__version__ = "1.0.0"
