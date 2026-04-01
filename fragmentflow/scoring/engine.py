"""IdentityMatchEngine — cross-correlation scoring engine.

Scoring weights (from project brief):
    email_username_to_handle  = 40 points  (username prefix of email matches a found handle)
    social_profile_match      = 40 points  (EmailRep-reported platform confirmed by HandleChecker)
    cross_breach_exposure     = 60 points  (same email found in 2+ independent breach sources)
    bio_location              = 20 points  (reserved for future metadata cross-match)
    password_hash             = 100 points (reserved for direct hash comparison)

Weights are normalised to [0.0, 1.0] before being stored on CorrelationEdge.weight.
"""
from __future__ import annotations

from fragmentflow.models.enums import FragmentType
from fragmentflow.models.fragment import CollectionResult, CorrelationEdge


class IdentityMatchEngine:
    """Weighs and links identity fragments across multiple collection results."""

    WEIGHTS: dict[str, int] = {
        "unique_handle": 40,
        "password_hash": 100,
        "bio_location": 20,
        "cross_breach_exposure": 60,
        "social_profile_match": 40,
        "email_username_to_handle": 40,
    }

    # Breach-like attribute types across all collectors
    _BREACH_ATTR_TYPES = frozenset(
        {"breach", "paste", "credential_exposure", "credential_hit"}
    )

    def score(self, results: list[CollectionResult]) -> list[CorrelationEdge]:
        """Cross-correlate fragments and return weighted CorrelationEdges.

        Runs three correlation passes:
        1. Email-prefix → handle linkage
        2. Cross-source breach exposure confirmation
        3. EmailRep social profile → HandleChecker hit match
        """
        email_results = [
            r for r in results if r.identity.fragment_type == FragmentType.EMAIL
        ]
        handle_results = [
            r for r in results if r.identity.fragment_type == FragmentType.USERNAME
        ]

        edges: list[CorrelationEdge] = []
        edges.extend(self._correlate_email_to_handle(email_results, handle_results))
        edges.extend(self._correlate_cross_breach(email_results))
        edges.extend(self._correlate_social_profiles(email_results, handle_results))
        return edges

    # ------------------------------------------------------------------ #
    #  Correlation passes                                                  #
    # ------------------------------------------------------------------ #

    def _correlate_email_to_handle(
        self,
        email_results: list[CollectionResult],
        handle_results: list[CollectionResult],
    ) -> list[CorrelationEdge]:
        """Link EMAIL identity to USERNAME identity when email prefix == handle."""
        edges = []
        for email_result in email_results:
            prefix = email_result.identity.label.split("@")[0].lower()
            for handle_result in handle_results:
                if handle_result.identity.label.lower() != prefix:
                    continue
                found_platforms = [
                    a.value
                    for a in handle_result.attributes
                    if a.metadata.get("found")
                ]
                if not found_platforms:
                    continue
                platform_list = ", ".join(found_platforms[:5])
                suffix = f" (+{len(found_platforms) - 5} more)" if len(found_platforms) > 5 else ""
                edges.append(
                    self._make_edge(
                        source_id=email_result.identity.node_id,
                        target_id=handle_result.identity.node_id,
                        correlation_type="email_username_to_handle",
                        weight=self.WEIGHTS["email_username_to_handle"] / 100.0,
                        evidence=[
                            f"Email prefix '{prefix}' matches handle '{handle_result.identity.label}'",
                            f"Handle confirmed on {len(found_platforms)} platform(s): "
                            f"{platform_list}{suffix}",
                        ],
                    )
                )
        return edges

    def _correlate_cross_breach(
        self, email_results: list[CollectionResult]
    ) -> list[CorrelationEdge]:
        """Link EMAIL results for the same address when multiple sources confirm exposure."""
        edges = []
        by_email: dict[str, list[CollectionResult]] = {}
        for r in email_results:
            by_email.setdefault(r.identity.label.lower(), []).append(r)

        for _email, group in by_email.items():
            # Only keep results that actually have breach-type attributes
            exposed = [
                (r, [a for a in r.attributes if a.attribute_type in self._BREACH_ATTR_TYPES])
                for r in group
            ]
            exposed = [(r, attrs) for r, attrs in exposed if attrs]

            if len(exposed) < 2:
                continue

            for i in range(len(exposed)):
                for j in range(i + 1, len(exposed)):
                    r1, attrs1 = exposed[i]
                    r2, attrs2 = exposed[j]
                    edges.append(
                        self._make_edge(
                            source_id=r1.identity.node_id,
                            target_id=r2.identity.node_id,
                            correlation_type="cross_breach_exposure",
                            weight=self.WEIGHTS["cross_breach_exposure"] / 100.0,
                            evidence=[
                                f"{r1.collector.upper()}: {len(attrs1)} exposure record(s)",
                                f"{r2.collector.upper()}: {len(attrs2)} exposure record(s)",
                                f"Independent sources both confirm breach exposure",
                            ],
                        )
                    )
        return edges

    def _correlate_social_profiles(
        self,
        email_results: list[CollectionResult],
        handle_results: list[CollectionResult],
    ) -> list[CorrelationEdge]:
        """Match EmailRep-reported social platforms against HandleChecker confirmed hits."""
        edges = []

        # Build map: platform_name → (CollectionResult, attr)
        emailrep_platforms: dict[str, CollectionResult] = {}
        for r in email_results:
            if r.collector != "emailrep":
                continue
            for attr in r.attributes:
                if attr.attribute_type == "social_profile":
                    emailrep_platforms[attr.value.lower()] = r

        if not emailrep_platforms:
            return edges

        for handle_result in handle_results:
            confirmed = {
                a.value.lower()
                for a in handle_result.attributes
                if a.metadata.get("found")
            }
            matches = set(emailrep_platforms.keys()) & confirmed
            if not matches:
                continue

            # Use the first matching emailrep result as the source node
            source_result = next(iter(emailrep_platforms[p] for p in matches))
            edges.append(
                self._make_edge(
                    source_id=source_result.identity.node_id,
                    target_id=handle_result.identity.node_id,
                    correlation_type="social_profile_match",
                    weight=self.WEIGHTS["social_profile_match"] / 100.0,
                    evidence=[
                        f"EmailRep reports accounts on: {', '.join(sorted(matches))}",
                        "HandleChecker independently confirmed presence on same platform(s)",
                    ],
                )
            )
        return edges

    # ------------------------------------------------------------------ #
    #  Factory helper                                                      #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _make_edge(
        source_id: str,
        target_id: str,
        correlation_type: str,
        weight: float,
        evidence: list[str],
    ) -> CorrelationEdge:
        return CorrelationEdge(
            source_node_id=source_id,
            target_node_id=target_id,
            correlation_type=correlation_type,
            weight=min(1.0, weight),
            evidence=evidence,
        )
