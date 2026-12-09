"""Architecture diagram definitions.

Writes docs/diagrams/sketch-*.svg. Edit the specs here, never the SVGs.
Output is deterministic (seeded jitter).
"""

from pathlib import Path

from sketch import write_all

OUT = Path(__file__).resolve().parent

DIAGRAMS = {
    "sketch-architecture": {
        "title": "Zero-trust control plane: sign in the cloud, enforce at the edge",
        "subtitle": "Tenant SYN-TENANT-CEDAR. One control-plane process publishes, syncs, "
        "enforces, grants, discovers and audits. Edges keep enforcing when the cloud is down.",
        "rows": [
            {
                "label": "Cloud control plane",
                "color": "blue",
                "chain": True,
                "boxes": [
                    ("adm", "Security administrator", None, "white"),
                    ("pm", "Policy manager", "validate rules\nembedded Rego", "blue"),
                    ("sign", "Signed bundle", "revision + outbox", "blue"),
                    ("sync", "Policy sync", "authenticated gRPC\nchunked transfer", "blue"),
                ],
            },
            {
                "label": "Edge backends (3)",
                "color": "green",
                "boxes": [
                    ("e1", "Edge HQ", "verify · activate\nlocal authorization", "green"),
                    ("e2", "Edge 2", "same checks", "green"),
                    ("e3", "Edge 3", "same checks", "green"),
                ],
            },
            {
                "groups": [
                    {
                        "label": "Endpoints",
                        "color": "gray",
                        "frac": 1,
                        "cols": 1,
                        "boxes": [
                            ("ep", "300 endpoint records", "acknowledge revision 2", "white"),
                        ],
                    },
                    {
                        "label": "Access broker",
                        "color": "orange",
                        "frac": 1,
                        "cols": 1,
                        "boxes": [
                            ("ab", "Privileged grants", "TTL 300 s · no self-approval",
                             "orange"),
                        ],
                    },
                    {
                        "label": "Audit",
                        "color": "purple",
                        "frac": 1,
                        "cols": 1,
                        "boxes": [
                            ("aud", "Audit service", "rows survive a store outage\n"
                             "audit_missing 0", "yellow"),
                        ],
                    },
                ]
            },
            {
                "label": "Production services (in-process stand-ins here)",
                "color": "gray",
                "fill": "white",
                "dash": "6 5",
                "boxes": [
                    ("pg", "PostgreSQL", None),
                    ("nats", "NATS", None),
                    ("redis", "Redis", None),
                    ("spire", "SPIRE", None),
                ],
            },
        ],
        "edges": [
            ("sync", "e3", None),
            ("sync", "e2", None),
            ("sync", "e1", None),
            ("e1", "ep", "sync"),
            ("e2", "ab", None),
            ("e3", "aud", None),
        ],
        "notes": [
            "Measured in-process: local authorization P95 2.05 ms · publish-and-sync to "
            "3 edges P95 32.2 ms.",
        ],
    },
    "sketch-policy-lifecycle": {
        "title": "Policy lifecycle at one edge",
        "subtitle": "A bad bundle never replaces the active one. A disconnected edge keeps "
        "the last good policy until its offline window ends.",
        "rows": [
            {
                "label": None,
                "chain": True,
                "boxes": [
                    ("val", "Validate rules", None, "blue"),
                    ("sign", "Sign bundle", None, "blue"),
                    ("commit", "Commit revision\n+ outbox", None, "blue"),
                    ("notify", "Notify over gRPC", None, "blue"),
                    ("verify", "Verify", "signature · tenant · revision\nwindow · format",
                     "yellow"),
                ],
            },
            {
                "label": None,
                "boxes": [
                    ("bad", "Reject", "signature_invalid\nrevision_replayed · "
                     "digest_mismatch", "red"),
                    ("act", "Activate atomically", "revision 2", "green"),
                ],
            },
            {
                "label": None,
                "boxes": [
                    ("safe", "Keep the safe state", "previous revision stays", "gray"),
                    ("ack", "Endpoints acknowledge", "audit rows written", "green"),
                    ("off", "Cloud unreachable", "permit until the window ends,\nthen "
                     "policy_expired", "orange"),
                ],
            },
        ],
        "edges": [
            ("verify", "bad", "invalid"),
            ("verify", "act", "valid"),
            ("bad", "safe", None),
            ("act", "ack", None),
            ("act", "off", "partition", {"dash": True}),
        ],
        "notes": ["A revoke during a partition reaches the edge after reconnect: grant_permit "
                  "→ grant_revoked."],
    },
}

if __name__ == "__main__":
    write_all(DIAGRAMS, OUT)
