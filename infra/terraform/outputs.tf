output "vpc_id" {
  description = "Provisioned VPC identifier"
  value       = module.network.vpc_id
}

output "audit_bucket_name" {
  description = "Encrypted S3 bucket for compliance & audit reports"
  value       = module.aws_hardened.audit_bucket_name
}

output "ec2_instance_id" {
  description = "Hardened EC2 instance ID in LocalStack"
  value       = module.aws_hardened.ec2_instance_id
}

output "kind_cluster_endpoint" {
  description = "Kubernetes API endpoint for the kind cluster"
  value       = module.kubernetes_cluster.endpoint
}

output "kubeconfig_path" {
  description = "Path to the generated kubeconfig"
  value       = module.kubernetes_cluster.kubeconfig_path
}
