resource "aws_iam_role" "jupiterone" {
  name = "JupiterOne"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": ["arn:aws:iam::612791702201:root","arn:aws:iam::592277296164:root","arn:aws:iam::543056157939:root","arn:aws:iam::688694159727:root","arn:aws:iam::248422699954:root","arn:aws:iam::703115985002:root"]
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<External Id>"
        }
      }
    }
  ]
}
EOF
}

output "aws_iam_role_jupiterone_role_arn" {
  value = "${aws_iam_role.jupiterone.arn}"
}

resource "aws_iam_policy" "jupiterone_security_audit_policy" {
  name = "JupiterOneSecurityAudit"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Resource": "*",
      "Action": [
        "access-analyzer:List*",
        "account:Get*",
        "acm-pca:List*",
        "acm:Describe*",
        "acm:List*",
        "aidevops:DescribePrivateConnection",
        "aidevops:GetAgentSpace",
        "aidevops:GetOperatorApp",
        "aidevops:GetService",
        "aidevops:ListAgentSpaces",
        "aidevops:ListAssociations",
        "aidevops:ListPrivateConnections",
        "aidevops:ListServices",
        "airflow:Get*",
        "airflow:List*",
        "appconfig:Get*",
        "appconfig:List*",
        "application-autoscaling:DescribeScalableTargets",
        "application-autoscaling:DescribeScalingPolicies",
        "aps:Describe*",
        "aps:Get*",
        "aps:List*",
        "athena:Get*",
        "athena:List*",
        "auditmanager:Get*",
        "auditmanager:List*",
        "autoscaling:Describe*",
        "aws-marketplace:Get*",
        "aws-marketplace:List*",
        "backup:Get*",
        "backup:List*",
        "batch:Describe*",
        "batch:List*",
        "bedrock-agentcore:Get*",
        "bedrock-agentcore:List*",
        "bedrock:Get*",
        "bedrock:List*",
        "cloudformation:Describe*",
        "cloudformation:List*",
        "cloudfront:Get*",
        "cloudfront:List*",
        "cloudhsm:Describe*",
        "cloudhsm:List*",
        "cloudtrail:Describe*",
        "cloudtrail:Get*",
        "cloudtrail:List*",
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
        "codeartifact:Describe*",
        "codeartifact:Get*",
        "codeartifact:List*",
        "codebuild:BatchGet*",
        "codebuild:Get*",
        "codebuild:List*",
        "codecommit:Get*",
        "codecommit:List*",
        "codedeploy:BatchGet*",
        "codedeploy:Get*",
        "codedeploy:List*",
        "codeguru-profiler:List*",
        "codeguru-reviewer:Describe*",
        "codeguru-reviewer:List*",
        "codepipeline:Get*",
        "codepipeline:List*",
        "cognito-identity:Describe*",
        "cognito-identity:List*",
        "cognito-idp:Describe*",
        "cognito-idp:List*",
        "config:BatchGet*",
        "config:Describe*",
        "config:Get*",
        "datasync:Describe*",
        "datasync:List*",
        "dax:Describe*",
        "detective:Get*",
        "detective:List*",
        "devops-guru:Describe*",
        "devops-guru:List*",
        "directconnect:Describe*",
        "dms:Describe*",
        "dms:List*",
        "ds:Describe*",
        "dynamodb:Describe*",
        "dynamodb:List*",
        "ec2:Describe*",
        "ec2:Get*",
        "ec2:GetIpam*",
        "ec2:ListImagesInRecycleBin",
        "ec2:ListSnapshotsInRecycleBin",
        "ec2:ListVolumesInRecycleBin",
        "ec2:Search*",
        "ecr:Describe*",
        "ecr:Get*",
        "ecr:List*",
        "ecs:Describe*",
        "ecs:List*",
        "eks:Describe*",
        "eks:List*",
        "elasticache:Describe*",
        "elasticache:List*",
        "elasticfilesystem:Describe*",
        "elasticloadbalancing:Describe*",
        "elasticmapreduce:Describe*",
        "elasticmapreduce:List*",
        "emr-serverless:Get*",
        "emr-serverless:List*",
        "es:Describe*",
        "es:List*",
        "events:DescribeApiDestination",
        "events:DescribeArchive",
        "events:DescribeConnection",
        "events:DescribeEventBus",
        "events:List*",
        "firehose:Describe*",
        "firehose:List*",
        "fms:List*",
        "fsx:Describe*",
        "glacier:Get*",
        "glacier:List*",
        "globalaccelerator:List*",
        "glue:Get*",
        "glue:List*",
        "grafana:Describe*",
        "grafana:List*",
        "guardduty:Describe*",
        "guardduty:Get*",
        "guardduty:List*",
        "health:Describe*",
        "iam:Generate*",
        "iam:Get*",
        "iam:List*",
        "identitystore:List*",
        "imagebuilder:Get*",
        "imagebuilder:List*",
        "inspector:Describe*",
        "inspector:List*",
        "inspector2:Describe*",
        "inspector2:Get*",
        "inspector2:List*",
        "kafka:Get*",
        "kafka:List*",
        "kinesis:Describe*",
        "kinesis:List*",
        "kms:Describe*",
        "kms:Get*",
        "kms:List*",
        "lambda:Get*",
        "lambda:List*",
        "lex:Describe*",
        "lex:List*",
        "license-manager:List*",
        "logs:Describe*",
        "macie2:Describe*",
        "macie2:Get*",
        "macie2:List*",
        "mq:Describe*",
        "mq:List*",
        "neptune-graph:Get*",
        "neptune-graph:List*",
        "neptune:Describe*",
        "network-firewall:Describe*",
        "network-firewall:List*",
        "networkmanager:Get*",
        "networkmanager:List*",
        "nova-act:GetWorkflowDefinition",
        "nova-act:GetWorkflowRun",
        "nova-act:ListModels",
        "nova-act:ListWorkflowDefinitions",
        "nova-act:ListWorkflowRuns",
        "organizations:Describe*",
        "organizations:List*",
        "outposts:GetCatalogItem",
        "outposts:GetOrder",
        "outposts:GetOutpostInstanceTypes",
        "outposts:GetOutpostSupportedInstanceTypes",
        "outposts:GetPrivateConnectivityConfig",
        "outposts:ListAssetInstances",
        "outposts:ListAssets",
        "outposts:ListOrders",
        "outposts:ListOutposts",
        "outposts:ListSites",
        "quicksight:Describe*",
        "quicksight:List*",
        "ram:Get*",
        "ram:List*",
        "rbin:GetRule",
        "rbin:ListRules",
        "rbin:ListTagsForResource",
        "rds:Describe*",
        "redshift-serverless:List*",
        "redshift:Describe*",
        "resource-explorer-2:GetDefaultView",
        "resource-explorer-2:GetIndex",
        "resource-explorer-2:GetView",
        "resource-explorer-2:ListIndexes",
        "resource-explorer-2:ListTagsForResource",
        "resource-explorer-2:ListViews",
        "rolesanywhere:Get*",
        "rolesanywhere:List*",
        "route53:Get*",
        "route53:List*",
        "route53domains:Get*",
        "route53domains:List*",
        "route53profiles:Get*",
        "route53profiles:List*",
        "route53resolver:Get*",
        "route53resolver:List*",
        "s3:Get*",
        "s3:List*",
        "s3vectors:GetIndex",
        "s3vectors:GetVectorBucket",
        "s3vectors:GetVectorBucketLogging",
        "s3vectors:GetVectorBucketPolicy",
        "s3vectors:ListIndexes",
        "s3vectors:ListTagsForResource",
        "s3vectors:ListVectorBuckets",
        "sagemaker:Describe*",
        "sagemaker:List*",
        "secretsmanager:Describe*",
        "secretsmanager:Get*",
        "secretsmanager:List*",
        "securityagent:BatchGetAgentSpaces",
        "securityagent:BatchGetArtifactMetadata",
        "securityagent:BatchGetTargetDomains",
        "securityagent:BatchGetThreatModels",
        "securityagent:ListAgentSpaces",
        "securityagent:ListApplications",
        "securityagent:ListArtifacts",
        "securityagent:ListPrivateConnections",
        "securityagent:ListTagsForResource",
        "securityagent:ListTargetDomains",
        "securityagent:ListThreatModels",
        "securityhub:Describe*",
        "securityhub:Get*",
        "servicecatalog:DescribeConstraint",
        "servicecatalog:DescribePortfolio",
        "servicecatalog:DescribeProductAsAdmin",
        "servicecatalog:ListConstraintsForPortfolio",
        "servicecatalog:ListLaunchPaths",
        "servicecatalog:ListPortfolios",
        "servicecatalog:ListPortfoliosForProduct",
        "servicecatalog:ListPrincipalsForPortfolio",
        "servicecatalog:ListProvisioningArtifacts",
        "servicecatalog:ListResourcesForTagOption",
        "servicecatalog:ListTagOptions",
        "servicecatalog:SearchProductsAsAdmin",
        "servicediscovery:Get*",
        "servicediscovery:List*",
        "ses:Get*",
        "ses:List*",
        "shield:Describe*",
        "shield:Get*",
        "shield:List*",
        "signer:Get*",
        "signer:List*",
        "sns:Get*",
        "sns:List*",
        "sqs:Get*",
        "sqs:List*",
        "ssm:Describe*",
        "ssm:Get*",
        "ssm:List*",
        "sso:Describe*",
        "sso:Get*",
        "sso:List*",
        "states:Describe*",
        "states:List*",
        "storagegateway:Describe*",
        "storagegateway:List*",
        "tag:Get*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": [
        "apigateway:GET"
      ],
      "Resource": [
        "arn:aws:apigateway:*::/*"
      ]
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "jupiterone_security_audit_policy_attachment" {
  role       = "${ aws_iam_role.jupiterone.name }"
  policy_arn = "${ aws_iam_policy.jupiterone_security_audit_policy.arn }"
}

resource "aws_iam_policy" "jupiterone_security_audit_policy_2" {
  name = "JupiterOneSecurityAudit2"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Resource": "*",
      "Action": [
        "transfer:Describe*",
        "transfer:List*",
        "vpc-lattice:List*",
        "waf:Get*",
        "waf:List*",
        "wafv2:Get*",
        "wafv2:List*",
        "workspaces:Describe*",
        "xray:Get*",
        "xray:List*"
      ]
    }
  ]
}
EOF
}

resource "aws_iam_role_policy_attachment" "jupiterone_security_audit_policy_attachment_2" {
  role       = "${ aws_iam_role.jupiterone.name }"
  policy_arn = "${ aws_iam_policy.jupiterone_security_audit_policy_2.arn }"
}

resource "aws_iam_role_policy_attachment" "aws_security_audit_policy_attachment" {
  role       = "${ aws_iam_role.jupiterone.name }"
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}
