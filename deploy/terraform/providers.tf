# Every resource gets the tags in locals.tf. Credentials come from the usual AWS environment, not from this repository.
provider "aws" {
  region = var.region

  default_tags {
    tags = local.tags
  }
}
