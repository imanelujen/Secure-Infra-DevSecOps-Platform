module "network" {
  source = "./modules/network"

  project_name = var.project_name
  admin_cidr   = var.admin_cidr
}

module "aws_hardened" {
  source = "./modules/aws_hardened"

  project_name     = var.project_name
  subnet_id        = module.network.private_subnet_id
  app_sg_id        = module.network.app_security_group_id
  bastion_sg_id    = module.network.bastion_security_group_id
  vpc_id           = module.network.vpc_id
  enable_detailed_monitoring = !var.use_localstack
  enable_imdsv2              = !var.use_localstack
}

module "kubernetes_cluster" {
  source = "./modules/kubernetes_cluster"

  cluster_name        = var.cluster_name
  app_image           = var.app_image
  deploy_k8s_workloads = var.deploy_k8s_workloads
}
