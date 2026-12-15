provider "aws" {
  region                      = var.aws_region
  skip_credentials_validation = var.use_localstack
  skip_metadata_api_check     = var.use_localstack
  skip_requesting_account_id  = var.use_localstack
  s3_use_path_style           = var.use_localstack

  dynamic "endpoints" {
    for_each = var.use_localstack ? [1] : []
    content {
      ec2        = var.localstack_endpoint
      iam        = var.localstack_endpoint
      kms        = var.localstack_endpoint
      logs       = var.localstack_endpoint
      s3         = var.localstack_endpoint
      sts        = var.localstack_endpoint
      cloudtrail = var.localstack_endpoint
    }
  }
}

provider "kind" {}

provider "kubernetes" {
  host                   = module.kubernetes_cluster.endpoint
  client_certificate     = module.kubernetes_cluster.client_certificate
  client_key             = module.kubernetes_cluster.client_key
  cluster_ca_certificate = module.kubernetes_cluster.cluster_ca_certificate
}

provider "helm" {
  kubernetes {
    host                   = module.kubernetes_cluster.endpoint
    client_certificate     = module.kubernetes_cluster.client_certificate
    client_key             = module.kubernetes_cluster.client_key
    cluster_ca_certificate = module.kubernetes_cluster.cluster_ca_certificate
  }
}
