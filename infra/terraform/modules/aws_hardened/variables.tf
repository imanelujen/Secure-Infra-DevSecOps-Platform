variable "project_name" {
  type = string
}

variable "subnet_id" {
  type = string
}

variable "app_sg_id" {
  type = string
}

variable "bastion_sg_id" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "enable_detailed_monitoring" {
  type = bool
}

variable "enable_imdsv2" {
  type = bool
}
