variable "aws_region" {
  description = "AWS region (LocalStack or AWS)"
  type        = string
  default     = "eu-west-1"
}

variable "localstack_endpoint" {
  description = "LocalStack gateway URL (empty string for real AWS)"
  type        = string
  default     = "http://localhost:4566"
}

variable "use_localstack" {
  description = "Target LocalStack emulator instead of real AWS"
  type        = bool
  default     = true
}

variable "project_name" {
  description = "Prefix for all provisioned resources"
  type        = string
  default     = "devsecops-p2"
}

variable "admin_cidr" {
  description = "Trusted CIDR allowed for administrative access (never 0.0.0.0/0)"
  type        = string
  default     = "10.20.0.0/16"
}

variable "app_image" {
  description = "Container image reference for the FastAPI target application"
  type        = string
  default     = "localhost:5001/devsecops-target-api:1.0.0"
}

variable "cluster_name" {
  description = "Name of the kind Kubernetes cluster"
  type        = string
  default     = "devsecops-cluster"
}

variable "deploy_k8s_workloads" {
  description = "Deploy Kubernetes namespaces, workloads, Kyverno and monitoring via Terraform"
  type        = bool
  default     = true
}
