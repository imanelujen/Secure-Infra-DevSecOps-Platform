resource "kind_cluster" "default" {
  name           = var.cluster_name
  wait_for_ready = true

  kind_config {
    kind        = "Cluster"
    api_version = "kind.x-k8s.io/v1alpha4"

    containerd_config_patches = [
      <<-TOML
      [plugins."io.containerd.grpc.v1.cri".registry.mirrors."localhost:5001"]
        endpoint = ["http://devsecops-registry:5000"]
      TOML
    ]

    node {
      role = "control-plane"

      extra_port_mappings {
        container_port = 30080
        host_port      = 30080
        protocol       = "TCP"
      }

      extra_port_mappings {
        container_port = 30090
        host_port      = 30090
        protocol       = "TCP"
      }

      extra_port_mappings {
        container_port = 30300
        host_port      = 30300
        protocol       = "TCP"
      }
    }

    node {
      role = "worker"
    }
  }
}

resource "terraform_data" "connect_registry" {
  input = kind_cluster.default.name

  provisioner "local-exec" {
    command = "docker network connect kind devsecops-registry 2>/dev/null || true"
  }
}

resource "kubernetes_namespace" "app" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name = "devsecops-app"
    labels = {
      "pod-security.kubernetes.io/enforce" = "restricted"
      "pod-security.kubernetes.io/audit"   = "restricted"
      "pod-security.kubernetes.io/warn"    = "restricted"
    }
  }

  depends_on = [kind_cluster.default]
}

resource "kubernetes_namespace" "kyverno" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name = "kyverno"
  }

  depends_on = [kind_cluster.default]
}

resource "kubernetes_namespace" "monitoring" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name = "monitoring"
  }

  depends_on = [kind_cluster.default]
}

resource "helm_release" "kyverno" {
  count = var.deploy_k8s_workloads ? 1 : 0

  name       = "kyverno"
  repository = "https://kyverno.github.io/kyverno/"
  chart      = "kyverno"
  version    = "3.3.4"
  namespace  = kubernetes_namespace.kyverno[0].metadata[0].name
  wait       = true
  timeout    = 300

  set {
    name  = "admissionController.replicas"
    value = "1"
  }

  set {
    name  = "backgroundController.replicas"
    value = "1"
  }

  set {
    name  = "cleanupController.replicas"
    value = "1"
  }

  set {
    name  = "reportsController.replicas"
    value = "1"
  }
}

# Ephemeral strong PostgreSQL password generated at deploy time (never committed to Git)
resource "random_password" "postgres" {
  length           = 24
  special          = false
}

resource "kubernetes_secret" "postgres" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "postgres-credentials"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  data = {
    POSTGRES_USER     = "devsecops"
    POSTGRES_PASSWORD = random_password.postgres.result
    POSTGRES_DB       = "devsecops_db"
    DATABASE_URL      = "postgresql+psycopg2://devsecops:${random_password.postgres.result}@postgres:5432/devsecops_db"
  }
}

# Default-deny ingress/egress in devsecops-app, with explicit least-privilege rules
resource "kubernetes_network_policy" "default_deny" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "default-deny-all"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_network_policy" "allow_app_to_db" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "allow-api-to-postgres"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "postgres"
      }
    }

    ingress {
      from {
        pod_selector {
          match_labels = {
            app = "target-api"
          }
        }
      }
      ports {
        port     = "5432"
        protocol = "TCP"
      }
    }

    policy_types = ["Ingress"]
  }
}

resource "kubernetes_network_policy" "allow_api_traffic" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "allow-target-api-traffic"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  spec {
    pod_selector {
      match_labels = {
        app = "target-api"
      }
    }

    ingress {
      ports {
        port     = "8000"
        protocol = "TCP"
      }
    }

    egress {
      to {
        pod_selector {
          match_labels = {
            app = "postgres"
          }
        }
      }
      ports {
        port     = "5432"
        protocol = "TCP"
      }
    }

    egress {
      ports {
        port     = "53"
        protocol = "UDP"
      }
    }

    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_deployment" "postgres" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "postgres"
    namespace = kubernetes_namespace.app[0].metadata[0].name
    labels = {
      app = "postgres"
    }
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        app = "postgres"
      }
    }

    template {
      metadata {
        labels = {
          app = "postgres"
        }
      }

      spec {
        automount_service_account_token = false

        security_context {
          run_as_non_root = true
          run_as_user     = 999
          run_as_group    = 999
          fs_group        = 999
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "postgres"
          image             = "postgres:16.6-alpine"
          image_pull_policy = "IfNotPresent"

          port {
            container_port = 5432
          }

          env {
            name  = "PGDATA"
            value = "/var/lib/postgresql/data/pgdata"
          }

          env_from {
            secret_ref {
              name = kubernetes_secret.postgres[0].metadata[0].name
            }
          }

          security_context {
            run_as_non_root          = true
            allow_privilege_escalation = false
            read_only_root_filesystem  = false
            capabilities {
              drop = ["ALL"]
            }
          }

          resources {
            requests = {
              cpu    = "100m"
              memory = "128Mi"
            }
            limits = {
              cpu    = "300m"
              memory = "256Mi"
            }
          }

          volume_mount {
            name       = "pgdata"
            mount_path = "/var/lib/postgresql/data"
          }

          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }

          readiness_probe {
            exec {
              command = ["pg_isready", "-U", "devsecops", "-d", "devsecops_db"]
            }
            initial_delay_seconds = 5
            period_seconds        = 10
          }
        }

        volume {
          name = "pgdata"
          empty_dir {}
        }

        volume {
          name = "tmp"
          empty_dir {}
        }
      }
    }
  }
}

resource "kubernetes_service" "postgres" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "postgres"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  spec {
    selector = {
      app = "postgres"
    }

    port {
      port        = 5432
      target_port = 5432
    }
  }
}

resource "kubernetes_deployment" "target_api" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "target-api"
    namespace = kubernetes_namespace.app[0].metadata[0].name
    labels = {
      app = "target-api"
    }
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        app = "target-api"
      }
    }

    template {
      metadata {
        labels = {
          app = "target-api"
        }
        annotations = {
          "prometheus.io/scrape" = "true"
          "prometheus.io/port"   = "8000"
          "prometheus.io/path"   = "/metrics"
        }
      }

      spec {
        automount_service_account_token = false

        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "target-api"
          image             = var.app_image
          image_pull_policy = "IfNotPresent"

          port {
            container_port = 8000
          }

          env_from {
            secret_ref {
              name = kubernetes_secret.postgres[0].metadata[0].name
            }
          }

          security_context {
            run_as_non_root          = true
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }

          resources {
            requests = {
              cpu    = "100m"
              memory = "128Mi"
            }
            limits = {
              cpu    = "400m"
              memory = "256Mi"
            }
          }

          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }

          liveness_probe {
            http_get {
              path = "/healthz"
              port = 8000
            }
            initial_delay_seconds = 10
            period_seconds        = 15
          }

          readiness_probe {
            http_get {
              path = "/readyz"
              port = 8000
            }
            initial_delay_seconds = 8
            period_seconds        = 10
          }
        }

        volume {
          name = "tmp"
          empty_dir {}
        }
      }
    }
  }

  depends_on = [kubernetes_deployment.postgres, terraform_data.connect_registry]
}

resource "kubernetes_service" "target_api" {
  count = var.deploy_k8s_workloads ? 1 : 0

  metadata {
    name      = "target-api"
    namespace = kubernetes_namespace.app[0].metadata[0].name
  }

  spec {
    type = "NodePort"

    selector = {
      app = "target-api"
    }

    port {
      port        = 8000
      target_port = 8000
      node_port   = 30080
    }
  }
}
