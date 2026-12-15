variable "cluster_name" {
  type = string
}

variable "app_image" {
  type = string
}

variable "deploy_k8s_workloads" {
  type    = bool
  default = true
}
