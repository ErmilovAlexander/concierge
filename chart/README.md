# Secret Manager

The service uses a PostgreSQL connection with certificate and hostname verification. Configure an existing PostgreSQL connection or enable `cnpg.enabled` on a cluster with CloudNativePG. Provide a TLS Secret and OIDC issuer, client and administrator subjects. The setup service exposes the wizard while the replicas are sealed.

The optional CSI DaemonSet shares the Secrets Store CSI Driver's provider socket directory and uses a workload-specific TokenRequest audience. The VMServiceScrape option requires VictoriaMetrics Operator. See the project README for configuration and installation.
