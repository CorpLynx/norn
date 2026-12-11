variable "hub_role_arn" {
  description = "ARN of the Norn Central hub role that may assume this role."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/", var.hub_role_arn))
    error_message = "hub_role_arn must be an IAM role ARN."
  }
}

variable "external_id" {
  description = "sts:ExternalId the caller must present. Same value as external_id in Norn's account config."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.external_id) >= 8
    error_message = "external_id must be at least 8 characters."
  }
}

variable "allow_session_tag" {
  description = "Also allow sts:TagSession. Only needed when the pod identity association has session tags enabled."
  type        = bool
  default     = false
}

variable "role_name" {
  description = "Name of the role. Norn expects NornReadOnly."
  type        = string
  default     = "NornReadOnly"
}

variable "tags" {
  description = "Tags for the role."
  type        = map(string)
  default     = {}
}
