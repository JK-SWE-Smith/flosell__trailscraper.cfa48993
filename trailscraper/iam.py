"""Classes to deal with IAM Policies"""
import json
import os

import re

import six
from toolz import pipe
from toolz.curried import groupby as groupbyz
from toolz.curried import map as mapz

BASE_ACTION_PREFIXES = ["Describe", "Create", "Delete", "Update", "Detach", "Attach", "List", "Put", "Get", ]

# pylint: disable=invalid-name
class BaseElement:
    """Base Class for all IAM Policy classes"""

    def json_repr(self):
        """JSON representation of the class"""
        raise NotImplementedError

    def __eq__(self, other):
        if isinstance(other, self.__class__):
            return self.json_repr() == other.json_repr()

        return False

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.json_repr())

    def __repr__(self):
        return str(self.json_repr())


class Action(BaseElement):
    """Action in an IAM Policy."""

    def __init__(self, prefix, action):
        self.action = action
        self.prefix = prefix

    def json_repr(self):
        return ':'.join([self.prefix, self.action])

    def _base_action(self):
        without_prefix = self.action
        for prefix in BASE_ACTION_PREFIXES:
            without_prefix = re.sub(prefix, "", without_prefix)

        without_plural = re.sub(r"s$", "", without_prefix)

        return without_plural

    def matching_actions(self, allowed_prefixes):
        """Return a matching create action for this Action"""

        if not allowed_prefixes:
            allowed_prefixes = BASE_ACTION_PREFIXES

        potential_matches = [Action(prefix=self.prefix, action=action_prefix + self._base_action())
                             for action_prefix in allowed_prefixes]

        potential_matches += [Action(prefix=self.prefix, action=action_prefix + self._base_action() + "s")
                              for action_prefix in allowed_prefixes]

        return [potential_match
                for potential_match in potential_matches
                if potential_match in known_iam_actions(self.prefix) and potential_match != self]



class Statement(BaseElement):
    """Statement in an IAM Policy."""

    def __init__(self, Action, Effect, Resource):  # pylint: disable=redefined-outer-name
        self.Action = Action  # pylint: disable=invalid-name
        self.Effect = Effect  # pylint: disable=invalid-name
        self.Resource = Resource  # pylint: disable=invalid-name

    def json_repr(self):
        return {
            'Action': self.Action,
            'Effect': self.Effect,
            'Resource': self.Resource,
        }

    def merge(self, other):
        """Merge two statements into one."""
        if self.Effect != other.Effect:
            raise ValueError(f"Trying to combine two statements with differing effects: {self.Effect} {other.Effect}")

        effect = self.Effect

        actions = list(sorted(set(self.Action + other.Action), key=lambda action: action.json_repr()))
        resources = list(sorted(set(self.Resource + other.Resource)))

        return Statement(
            Effect=effect,
            Action=actions,
            Resource=resources,
        )

    def __action_list_strings(self):
        return "-".join([a.json_repr() for a in self.Action])

    def __lt__(self, other):
        if self.Effect != other.Effect:
            return self.Effect < other.Effect
        if self.Action != other.Action:
            # pylint: disable=W0212
            return self.__action_list_strings() < other.__action_list_strings()

        return "".join(self.Resource) < "".join(other.Resource)


class PolicyDocument(BaseElement):
    """IAM Policy Doument."""

    def __init__(self, Statement, Version="2012-10-17"):  # pylint: disable=redefined-outer-name
        self.Version = Version  # pylint: disable=invalid-name
        self.Statement = Statement  # pylint: disable=invalid-name

    def json_repr(self):
        return {
            'Version': self.Version,
            'Statement': self.Statement
        }

    def to_json(self):
        """Render object into IAM Policy JSON"""
        return json.dumps(self.json_repr(), cls=IAMJSONEncoder, indent=4, sort_keys=True)


class IAMJSONEncoder(json.JSONEncoder):
    """JSON Encoder using the json_repr functions"""

    def default(self, o):  # pylint: disable=method-hidden
        if hasattr(o, 'json_repr'):
            return o.json_repr()
        return json.JSONEncoder.default(self, o)


def _parse_action(action):
    parts = action.split(":")
    return Action(parts[0], parts[1])


def _parse_statement(statement):
    return Statement(Action=[_parse_action(action) for action in statement['Action']],
                     Effect=statement['Effect'],
                     Resource=statement['Resource'])


def _parse_statements(json_data):
    # TODO: jsonData could also be dict, aka one statement; similar things happen in the rest of the policy pylint: disable=fixme
    # https://github.com/flosell/iam-policy-json-to-terraform/blob/fafc231/converter/decode.go#L12-L22
    return [_parse_statement(statement) for statement in json_data]


def parse_policy_document(stream):
    """Parse a stream of JSON data to a PolicyDocument object"""
    if isinstance(stream, six.string_types):
        json_dict = json.loads(stream)
    else:
        json_dict = json.load(stream)

    return PolicyDocument(_parse_statements(json_dict['Statement']), Version=json_dict['Version'])


def all_known_iam_permissions():
    """Return a list of all known IAM actions"""
    # Common AWS service IAM actions
    # Format: "service:action"
    return [
        # AWS Access Analyzer
        "access-analyzer:ListAnalyzers",
        "access-analyzer:ListFindings",
        "access-analyzer:GetFinding",
        "access-analyzer:CreateAnalyzer",
        "access-analyzer:DeleteAnalyzer",

        # ACM
        "acm:ListCertificates",
        "acm:DescribeCertificate",
        "acm:RequestCertificate",
        "acm:DeleteCertificate",
        "acm:ImportCertificate",

        # APIGateway
        "apigateway:GET",
        "apigateway:POST",
        "apigateway:PUT",
        "apigateway:DELETE",
        "apigateway:PATCH",

        # Application Auto Scaling
        "application-autoscaling:DescribeScalableTargets",
        "application-autoscaling:RegisterScalableTarget",
        "application-autoscaling:DeregisterScalableTarget",

        # App Mesh
        "appmesh:ListMeshes",
        "appmesh:DescribeMesh",
        "appmesh:CreateMesh",
        "appmesh:DeleteMesh",

        # Athena
        "athena:ListWorkGroups",
        "athena:ListQueryExecutions",
        "athena:GetQueryExecution",
        "athena:StartQueryExecution",
        "athena:StopQueryExecution",

        # Auto Scaling
        "autoscaling:DescribeAutoScalingGroups",
        "autoscaling:DescribeAutoScalingInstances",
        "autoscaling:CreateAutoScalingGroup",
        "autoscaling:UpdateAutoScalingGroup",
        "autoscaling:DeleteAutoScalingGroup",
        "autoscaling:TerminateInstanceInAutoScalingGroup",

        # Backup
        "backup:ListBackupPlans",
        "backup:DescribeBackupPlan",
        "backup:CreateBackupPlan",
        "backup:DeleteBackupPlan",
        "backup:ListBackupVaults",

        # Batch
        "batch:DescribeJobDefinitions",
        "batch:SubmitJob",
        "batch:TerminateJob",
        "batch:CancelJob",

        # CloudFormation
        "cloudformation:ListStacks",
        "cloudformation:DescribeStacks",
        "cloudformation:CreateStack",
        "cloudformation:UpdateStack",
        "cloudformation:DeleteStack",

        # CloudFront
        "cloudfront:ListDistributions",
        "cloudfront:GetDistribution",
        "cloudfront:CreateDistribution",
        "cloudfront:UpdateDistribution",
        "cloudfront:DeleteDistribution",

        # CloudHSM
        "cloudhsm:DescribeClusters",
        "cloudhsm:ListTags",

        # CloudSearch
        "cloudsearch:ListDomains",
        "cloudsearch:DescribeDomains",

        # CloudTrail
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrail",
        "cloudtrail:CreateTrail",
        "cloudtrail:DeleteTrail",
        "cloudtrail:LookupEvents",

        # CloudWatch
        "cloudwatch:DescribeAlarms",
        "cloudwatch:PutMetricAlarm",
        "cloudwatch:DeleteAlarms",
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:ListMetrics",

        # CodeBuild
        "codebuild:ListProjects",
        "codebuild:ListBuilds",
        "codebuild:StartBuild",
        "codebuild:StopBuild",

        # CodeCommit
        "codecommit:ListRepositories",
        "codecommit:GetRepository",
        "codecommit:CreateRepository",
        "codecommit:DeleteRepository",

        # CodeDeploy
        "codedeploy:ListApplications",
        "codedeploy:GetApplication",
        "codedeploy:CreateApplication",
        "codedeploy:DeleteApplication",

        # CodePipeline
        "codepipeline:ListPipelines",
        "codepipeline:GetPipeline",
        "codepipeline:CreatePipeline",
        "codepipeline:DeletePipeline",

        # Cognito Identity
        "cognito-identity:ListIdentityPools",
        "cognito-identity:DescribeIdentityPool",
        "cognito-identity:CreateIdentityPool",
        "cognito-identity:DeleteIdentityPool",

        # Cognito User Pools
        "cognito-idp:ListUserPools",
        "cognito-idp:DescribeUserPool",
        "cognito-idp:CreateUserPool",
        "cognito-idp:DeleteUserPool",

        # Config
        "config:DescribeConfigRules",
        "config:PutConfigRule",
        "config:DeleteConfigRule",
        "config:DescribeConfigurationRecorderStatus",

        # Data Pipeline
        "datapipeline:ListPipelines",
        "datapipeline:GetPipelineDefinition",
        "datapipeline:PutPipelineDefinition",

        # Database Migration Service
        "dms:DescribeReplicationInstances",
        "dms:CreateReplicationInstance",
        "dms:DeleteReplicationInstance",

        # Device Farm
        "devicefarm:ListDevices",
        "devicefarm:GetDevice",

        # Direct Connect
        "directconnect:DescribeConnections",
        "directconnect:DescribeVirtualInterfaces",

        # DynamoDB
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
        "dynamodb:CreateTable",
        "dynamodb:UpdateTable",
        "dynamodb:DeleteTable",
        "dynamodb:GetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:Query",
        "dynamodb:Scan",

        # EC2
        "ec2:DescribeInstances",
        "ec2:DescribeImages",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",
        "ec2:DescribeKeyPairs",
        "ec2:DescribeTags",
        "ec2:DescribeSnapshots",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeRouteTables",
        "ec2:DescribeNatGateways",
        "ec2:DescribeAvailabilityZones",
        "ec2:RunInstances",
        "ec2:StopInstances",
        "ec2:StartInstances",
        "ec2:TerminateInstances",
        "ec2:CreateVolume",
        "ec2:DeleteVolume",
        "ec2:CreateSecurityGroup",
        "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:CreateKeyPair",
        "ec2:DeleteKeyPair",
        "ec2:CreateSnapshot",
        "ec2:DeleteSnapshot",
        "ec2:CreateVpc",
        "ec2:DeleteVpc",
        "ec2:CreateSubnet",
        "ec2:DeleteSubnet",
        "ec2:CreateInternetGateway",
        "ec2:DeleteInternetGateway",
        "ec2:AttachInternetGateway",
        "ec2:DetachInternetGateway",
        "ec2:CreateRouteTable",
        "ec2:DeleteRouteTable",
        "ec2:AssociateRouteTable",
        "ec2:DisassociateRouteTable",
        "ec2:CreateRoute",
        "ec2:DeleteRoute",
        "ec2:AllocateAddress",
        "ec2:ReleaseAddress",
        "ec2:AssociateAddress",
        "ec2:DisassociateAddress",
        "ec2:CreateNetworkInterface",
        "ec2:DeleteNetworkInterface",
        "ec2:DescribeInstanceStatus",

        # ECR
        "ecr:DescribeRepositories",
        "ecr:CreateRepository",
        "ecr:DeleteRepository",
        "ecr:ListImages",
        "ecr:DescribeImages",

        # ECS
        "ecs:ListClusters",
        "ecs:DescribeClusters",
        "ecs:CreateCluster",
        "ecs:DeleteCluster",
        "ecs:ListServices",
        "ecs:DescribeServices",
        "ecs:CreateService",
        "ecs:UpdateService",
        "ecs:DeleteService",
        "ecs:ListTasks",
        "ecs:DescribeTasks",
        "ecs:RunTask",
        "ecs:StopTask",

        # EFS
        "efs:DescribeFileSystems",
        "efs:CreateFileSystem",
        "efs:DeleteFileSystem",
        "efs:DescribeMountTargets",

        # ElastiCache
        "elasticache:DescribeCacheClusters",
        "elasticache:CreateCacheCluster",
        "elasticache:DeleteCacheCluster",
        "elasticache:DescribeCacheSubnetGroups",

        # Elastic Beanstalk
        "elasticbeanstalk:DescribeApplications",
        "elasticbeanstalk:DescribeEnvironments",
        "elasticbeanstalk:CreateApplication",
        "elasticbeanstalk:CreateEnvironment",

        # Elastic Load Balancing
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:CreateLoadBalancer",
        "elasticloadbalancing:DeleteLoadBalancer",
        "elasticloadbalancing:CreateListener",
        "elasticloadbalancing:CreateRule",
        "elasticloadbalancing:CreateTargetGroup",
        "elasticloadbalancing:DeleteTargetGroup",

        # Elasticsearch
        "es:ListDomainNames",
        "es:DescribeElasticsearchDomain",
        "es:CreateElasticsearchDomain",
        "es:DeleteElasticsearchDomain",

        # EMR
        "emr:ListClusters",
        "emr:DescribeCluster",
        "emr:CreateCluster",
        "emr:TerminateCluster",
        "emr:ListSteps",

        # EventBridge (CloudWatch Events)
        "events:ListRules",
        "events:DescribeRule",
        "events:PutRule",
        "events:DeleteRule",
        "events:ListTargetsByRule",
        "events:PutTargets",
        "events:RemoveTargets",

        # Firehose
        "firehose:ListDeliveryStreams",
        "firehose:DescribeDeliveryStream",
        "firehose:CreateDeliveryStream",
        "firehose:DeleteDeliveryStream",

        # GameLift
        "gamelift:ListFleets",
        "gamelift:DescribeFleetAttributes",

        # Glacier
        "glacier:ListVaults",
        "glacier:DescribeVault",
        "glacier:CreateVault",
        "glacier:DeleteVault",

        # Global Accelerator
        "globalaccelerator:ListAccelerators",
        "globalaccelerator:DescribeAccelerator",

        # Glue
        "glue:ListCrawlers",
        "glue:DescribeCrawler",
        "glue:CreateCrawler",
        "glue:StartCrawler",
        "glue:StopCrawler",
        "glue:DeleteCrawler",
        "glue:ListJobs",
        "glue:DescribeJob",
        "glue:CreateJob",
        "glue:DeleteJob",

        # GuardDuty
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:ListFindings",

        # IAM
        "iam:ListUsers",
        "iam:GetUser",
        "iam:CreateUser",
        "iam:UpdateUser",
        "iam:DeleteUser",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:CreateRole",
        "iam:UpdateRole",
        "iam:DeleteRole",
        "iam:ListPolicies",
        "iam:GetPolicy",
        "iam:CreatePolicy",
        "iam:DeletePolicy",
        "iam:ListPolicyVersions",
        "iam:GetPolicyVersion",
        "iam:CreatePolicyVersion",
        "iam:DeletePolicyVersion",
        "iam:ListGroups",
        "iam:GetGroup",
        "iam:CreateGroup",
        "iam:DeleteGroup",
        "iam:ListAccessKeys",
        "iam:CreateAccessKey",
        "iam:DeleteAccessKey",
        "iam:ListUserPolicies",
        "iam:PutUserPolicy",
        "iam:DeleteUserPolicy",
        "iam:ListRolePolicies",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:AttachUserPolicy",
        "iam:DetachUserPolicy",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:ListInstanceProfiles",
        "iam:CreateInstanceProfile",
        "iam:DeleteInstanceProfile",
        "iam:AddRoleToInstanceProfile",
        "iam:RemoveRoleFromInstanceProfile",
        "iam:ListServerCertificates",
        "iam:UploadServerCertificate",
        "iam:DeleteServerCertificate",
        "iam:ListMFADevices",
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:DisableMFADevice",
        "iam:ListSSHPublicKeys",
        "iam:GetSSHPublicKey",
        "iam:GetLoginProfile",
        "iam:CreateLoginProfile",
        "iam:DeleteLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:ListServiceSpecificCredentials",
        "iam:CreateServiceSpecificCredential",
        "iam:DeleteServiceSpecificCredential",
        "iam:UpdateServiceSpecificCredential",
        "iam:ResetServiceSpecificCredential",
        "iam:ListSigningCertificates",
        "iam:UploadSigningCertificate",
        "iam:DeleteSigningCertificate",
        "iam:UpdateSigningCertificate",
        "iam:SimulatePrincipalPolicy",
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "iam:UpdateAccountPasswordPolicy",
        "iam:ListAccountAliases",
        "iam:CreateAccountAlias",
        "iam:DeleteAccountAlias",

        # Inspector
        "inspector:ListAssessmentRuns",
        "inspector:DescribeAssessmentRuns",
        "inspector:ListAssessmentTargets",
        "inspector:DescribeAssessmentTargets",

        # IoT
        "iot:ListThings",
        "iot:DescribeThing",
        "iot:CreateThing",
        "iot:DeleteThing",
        "iot:ListThingTypes",
        "iot:ListTopicRules",
        "iot:DescribeTopicRule",
        "iot:CreateTopicRule",
        "iot:ReplaceTopicRule",

        # IoT Analytics
        "iotanalytics:ListChannels",
        "iotanalytics:DescribeChannel",
        "iotanalytics:CreateChannel",
        "iotanalytics:DeleteChannel",

        # Kinesis
        "kinesis:ListStreams",
        "kinesis:DescribeStream",
        "kinesis:CreateStream",
        "kinesis:DeleteStream",
        "kinesis:GetRecords",
        "kinesis:GetShardIterator",
        "kinesis:PutRecord",
        "kinesis:PutRecords",

        # Kinesis Analytics
        "kinesisanalytics:ListApplications",
        "kinesisanalytics:DescribeApplication",
        "kinesisanalytics:CreateApplication",
        "kinesisanalytics:DeleteApplication",

        # KMS
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:CreateKey",
        "kms:DeleteKey",
        "kms:ScheduleKeyDeletion",
        "kms:ListAliases",
        "kms:DescribeAlias",
        "kms:CreateAlias",
        "kms:DeleteAlias",
        "kms:ListKeyPolicies",
        "kms:GetKeyPolicy",
        "kms:PutKeyPolicy",
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncrypt",
        "kms:GenerateDataKey",
        "kms:EnableKey",
        "kms:DisableKey",

        # Lambda
        "lambda:ListFunctions",
        "lambda:GetFunction",
        "lambda:CreateFunction",
        "lambda:DeleteFunction",
        "lambda:UpdateFunctionConfiguration",
        "lambda:UpdateFunctionCode",
        "lambda:InvokeFunction",
        "lambda:AddPermission",
        "lambda:RemovePermission",
        "lambda:GetPolicy",
        "lambda:ListVersionsByFunction",
        "lambda:ListAliases",
        "lambda:PublishVersion",
        "lambda:DeleteFunctionVersion",

        # Lightsail
        "lightsail:GetInstances",
        "lightsail:GetInstance",
        "lightsail:CreateInstances",
        "lightsail:DeleteInstance",
        "lightsail:GetBundles",

        # CloudWatch Logs
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
        "logs:CreateLogGroup",
        "logs:DeleteLogGroup",
        "logs:CreateLogStream",
        "logs:DeleteLogStream",
        "logs:PutLogEvents",
        "logs:FilterLogEvents",

        # Machine Learning
        "machinelearning:ListMLModels",
        "machinelearning:DescribeMLModel",
        "machinelearning:CreateMLModel",
        "machinelearning:DeleteMLModel",

        # Managed Blockchain
        "managedblockchain:ListNetworks",
        "managedblockchain:ListNodes",
        "managedblockchain:ListMembers",

        # MediaConvert
        "mediaconvert:ListJobTemplates",
        "mediaconvert:GetJobTemplate",
        "mediaconvert:ListJobs",
        "mediaconvert:GetJob",

        # MediaLive
        "medialive:ListChannels",
        "medialive:DescribeChannel",
        "medialive:CreateChannel",
        "medialive:DeleteChannel",

        # MediaPackage
        "mediapackage:ListChannels",
        "mediapackage:DescribeChannel",
        "mediapackage:CreateChannel",
        "mediapackage:DeleteChannel",

        # MediaStore
        "mediastore:ListContainers",
        "mediastore:DescribeContainer",
        "mediastore:CreateContainer",
        "mediastore:DeleteContainer",

        # Neptune
        "neptune:DescribeDBInstances",
        "neptune:CreateDBInstance",
        "neptune:DeleteDBInstance",
        "neptune:ModifyDBInstance",

        # OpsWorks
        "opsworks:DescribeStacks",
        "opsworks:DescribeLayers",
        "opsworks:DescribeInstances",
        "opsworks:CreateStack",
        "opsworks:DeleteStack",

        # Organizations
        "organizations:ListAccounts",
        "organizations:DescribeAccount",
        "organizations:CreateAccount",
        "organizations:DeleteAccount",
        "organizations:ListOrganizationalUnits",
        "organizations:ListRoots",
        "organizations:ListPolicies",
        "organizations:DescribePolicy",
        "organizations:CreatePolicy",
        "organizations:DeletePolicy",
        "organizations:AttachPolicy",
        "organizations:DetachPolicy",

        # Pinpoint
        "pinpoint:GetApps",
        "pinpoint:GetApp",
        "pinpoint:CreateApp",
        "pinpoint:DeleteApp",

        # Polly
        "polly:ListLexicons",
        "polly:DescribeLexicon",
        "polly:SynthesizeSpeech",

        # RAM
        "ram:ListResources",
        "ram:ListPrincipals",
        "ram:ListResourceShares",
        "ram:CreateResourceShare",
        "ram:DeleteResourceShare",
        "ram:AssociateResourceShare",
        "ram:DisassociateResourceShare",

        # RDS
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBEngineVersions",
        "rds:DescribeDBParameterGroups",
        "rds:DescribeDBParameters",
        "rds:DescribeDBSubnetGroups",
        "rds:DescribeOptionGroups",
        "rds:DescribeReservedDBInstances",
        "rds:DescribeEvents",
        "rds:DescribeDBLogFiles",
        "rds:DescribeDBSecurityGroups",
        "rds:CreateDBInstance",
        "rds:CreateDBCluster",
        "rds:DeleteDBInstance",
        "rds:DeleteDBCluster",
        "rds:ModifyDBInstance",
        "rds:ModifyDBCluster",
        "rds:StartDBInstance",
        "rds:StopDBInstance",
        "rds:RebootDBInstance",
        "rds:AddTagsToResource",
        "rds:RemoveTagsFromResource",
        "rds:ListTagsForResource",

        # Redshift
        "redshift:DescribeClusters",
        "redshift:DescribeClusterSubnetGroups",
        "redshift:DescribeClusterSecurityGroups",
        "redshift:CreateCluster",
        "redshift:DeleteCluster",
        "redshift:ModifyCluster",
        "redshift:RebootCluster",

        # Rekognition
        "rekognition:ListCollections",
        "rekognition:DescribeCollection",
        "rekognition:CreateCollection",
        "rekognition:DeleteCollection",
        "rekognition:ListFaces",
        "rekognition:IndexFaces",
        "rekognition:SearchFaces",
        "rekognition:DetectLabels",
        "rekognition:DetectFaces",

        # Resource Access Manager
        "ram:ListResources",
        "ram:ListPrincipals",
        "ram:ListResourceShares",
        "ram:CreateResourceShare",
        "ram:DeleteResourceShare",
        "ram:EnableSharingWithAwsOrganization",
        "ram:AssociateResourceShare",
        "ram:DisassociateResourceShare",

        # Route 53
        "route53:ListHostedZones",
        "route53:GetHostedZone",
        "route53:CreateHostedZone",
        "route53:DeleteHostedZone",
        "route53:ListResourceRecordSets",
        "route53:ListTrafficPolicyInstances",
        "route53:GetTrafficPolicyInstance",
        "route53:CreateTrafficPolicy",
        "route53:DeleteTrafficPolicy",
        "route53:ChangeResourceRecordSets",

        # S3
        "s3:ListBucket",
        "s3:ListBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetBucketCORS",
        "s3:GetBucketVersioning",
        "s3:GetBucketWebsite",
        "s3:GetBucketNotification",
        "s3:GetBucketLogging",
        "s3:GetBucketLifecycle",
        "s3:GetBucketLifecycleConfiguration",
        "s3:GetBucketTagging",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPublicAccessBlock",
        "s3:PutBucketPolicy",
        "s3:PutBucketAcl",
        "s3:PutBucketCORS",
        "s3:PutBucketVersioning",
        "s3:PutBucketWebsite",
        "s3:PutBucketNotification",
        "s3:PutBucketLogging",
        "s3:PutBucketLifecycle",
        "s3:PutBucketLifecycleConfiguration",
        "s3:PutBucketTagging",
        "s3:PutBucketOwnershipControls",
        "s3:PutBucketPublicAccessBlock",
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:DeleteBucketCORS",
        "s3:DeleteBucketWebsite",
        "s3:DeleteBucketLifecycle",
        "s3:DeleteBucketTagging",
        "s3:ListMultipartUploadParts",
        "s3:ListBucketMultipartUploads",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectAcl",
        "s3:GetObjectVersionAcl",
        "s3:GetObjectTorrent",
        "s3:GetObjectAttributes",
        "s3:PutObject",
        "s3:PutObjectAcl",
        "s3:PutObjectVersionAcl",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:AbortMultipartUpload",
        "s3:CreateMultipartUpload",
        "s3:UploadPart",
        "s3:CompleteMultipartUpload",
        "s3:CopyObject",
        "s3:RestoreObject",

        # SageMaker
        "sagemaker:ListModels",
        "sagemaker:DescribeModel",
        "sagemaker:CreateModel",
        "sagemaker:DeleteModel",
        "sagemaker:ListEndpoints",
        "sagemaker:DescribeEndpoint",
        "sagemaker:CreateEndpoint",
        "sagemaker:DeleteEndpoint",
        "sagemaker:UpdateEndpoint",
        "sagemaker:ListEndpointConfigs",
        "sagemaker:DescribeEndpointConfig",
        "sagemaker:CreateEndpointConfig",
        "sagemaker:DeleteEndpointConfig",
        "sagemaker:ListTrainingJobs",
        "sagemaker:DescribeTrainingJob",
        "sagemaker:CreateTrainingJob",
        "sagemaker:StopTrainingJob",
        "sagemaker:ListNotebookInstances",
        "sagemaker:DescribeNotebookInstance",
        "sagemaker:CreateNotebookInstance",
        "sagemaker:DeleteNotebookInstance",
        "sagemaker:UpdateNotebookInstance",

        # Secrets Manager
        "secretsmanager:ListSecrets",
        "secretsmanager:DescribeSecret",
        "secretsmanager:CreateSecret",
        "secretsmanager:DeleteSecret",
        "secretsmanager:PutSecretValue",
        "secretsmanager:GetSecretValue",
        "secretsmanager:RotateSecret",
        "secretsmanager:TagResource",
        "secretsmanager:UntagResource",

        # Security Hub
        "securityhub:ListInvitations",
        "securityhub:ListMasters",
        "securityhub:ListMembers",
        "securityhub:GetFindings",
        "securityhub:GetInsightResults",
        "securityhub:GetInvitationsCount",

        # Service Catalog
        "servicecatalog:ListPortfolios",
        "servicecatalog:DescribePortfolio",
        "servicecatalog:CreatePortfolio",
        "servicecatalog:DeletePortfolio",
        "servicecatalog:ListProducts",
        "servicecatalog:DescribeProduct",
        "servicecatalog:ListLaunchPaths",

        # SES
        "ses:ListIdentities",
        "ses:DescribeIdentity",
        "ses:VerifyEmailIdentity",
        "ses:DeleteIdentity",
        "ses:SendEmail",
        "ses:SendRawEmail",
        "ses:GetSendQuota",
        "ses:GetSendStatistics",

        # SFN
        "states:ListStateMachines",
        "states:DescribeStateMachine",
        "states:CreateStateMachine",
        "states:DeleteStateMachine",
        "states:UpdateStateMachine",
        "states:StartExecution",
        "states:StopExecution",
        "states:ListExecutions",
        "states:DescribeExecution",

        # SMS
        "sms:ListApps",
        "sms:GetApp",
        "sms:CreateApp",
        "sms:DeleteApp",
        "sms:UpdateApp",

        # Snowball
        "snowball:ListJobs",
        "snowball:DescribeJob",
        "snowball:CreateJob",
        "snowball:CancelJob",

        # SNS
        "sns:ListTopics",
        "sns:DescribeTopic",
        "sns:CreateTopic",
        "sns:DeleteTopic",
        "sns:ListSubscriptions",
        "sns:ListSubscriptionsByTopic",
        "sns:Subscribe",
        "sns:Unsubscribe",
        "sns:Publish",
        "sns:SetTopicAttributes",
        "sns:GetTopicAttributes",

        # SQS
        "sqs:ListQueues",
        "sqs:GetQueueUrl",
        "sqs:CreateQueue",
        "sqs:DeleteQueue",
        "sqs:SendMessage",
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:PurgeQueue",
        "sqs:GetQueueAttributes",
        "sqs:SetQueueAttributes",
        "sqs:ChangeMessageVisibility",
        "sqs:ListDeadLetterSourceQueues",

        # SSM
        "ssm:ListDocuments",
        "ssm:DescribeDocument",
        "ssm:CreateDocument",
        "ssm:DeleteDocument",
        "ssm:GetDocument",
        "ssm:DescribeInstanceInformation",
        "ssm:ListInstanceInformation",
        "ssm:SendCommand",
        "ssm:CancelCommand",
        "ssm:ListCommands",
        "ssm:GetCommandInvocation",
        "ssm:DescribeInstancePatches",
        "ssm:PatchInstanceWithRollback",
        "ssm:CreatePatchBaseline",
        "ssm:DeletePatchBaseline",
        "ssm:DescribePatchBaselines",
        "ssm:UpdatePatchBaseline",
        "ssm:RegisterDefaultPatchBaseline",
        "ssm:RegisterPatchBaselineForPatchGroup",
        "ssm:GetParameters",
        "ssm:GetParameter",
        "ssm:PutParameter",
        "ssm:DeleteParameter",
        "ssm:DescribeParameters",
        "ssm:ListTagsForResource",
        "ssm:AddTagsToResource",
        "ssm:RemoveTagsFromResource",

        # Step Functions
        "states:ListStateMachines",
        "states:DescribeStateMachine",
        "states:CreateStateMachine",
        "states:DeleteStateMachine",
        "states:UpdateStateMachine",
        "states:StartExecution",
        "states:StopExecution",
        "states:ListExecutions",
        "states:DescribeExecution",
        "states:GetExecutionHistory",

        # Storage Gateway
        "storagegateway:ListGateways",
        "storagegateway:DescribeGatewayInformation",
        "storagegateway:ListVolumes",
        "storagegateway:DescribeCachediSCSIVolumes",
        "storagegateway:ListFileShares",
        "storagegateway:DescribeSMBFileShares",

        # STS
        "sts:GetCallerIdentity",
        "sts:AssumeRole",
        "sts:AssumeRoleWithSAML",
        "sts:AssumeRoleWithWebIdentity",
        "sts:GetSessionToken",
        "sts:DecodeAuthorizationMessage",

        # Support
        "support:DescribeCases",
        "support:CreateCase",
        "support:ResolveCase",

        # SWF
        "swf:ListDomains",
        "swf:DescribeDomain",
        "swf:RegisterDomain",
        "swf:DeprecateDomain",
        "swf:ListWorkflowTypes",
        "swf:DescribeWorkflowType",
        "swf:RegisterWorkflowType",
        "swf:StartWorkflowExecution",
        "swf:SignalWorkflowExecution",
        "swf:RequestCancelWorkflowExecution",
        "swf:ListOpenWorkflowExecutions",
        "swf:ListClosedWorkflowExecutions",

        # Textract
        "textract:DetectDocumentText",
        "textract:AnalyzeDocument",
        "textract:GetDocumentAnalysis",
        "textract:GetTextDetection",

        # Transcribe
        "transcribe:ListTranscriptionJobs",
        "transcribe:GetTranscriptionJob",
        "transcribe:StartTranscriptionJob",
        "transcribe:DeleteTranscriptionJob",
        "transcribe:ListVocabulary",
        "transcribe:GetVocabulary",

        # Transfer
        "transfer:ListServers",
        "transfer:DescribeServer",
        "transfer:CreateServer",
        "transfer:DeleteServer",
        "transfer:ListUsers",
        "transfer:DescribeUser",
        "transfer:CreateUser",
        "transfer:DeleteUser",

        # Translate
        "translate:ListTerminologies",
        "translate:GetTerminology",
        "translate:TranslateText",

        # WAF
        "waf:ListWebACLs",
        "waf:GetWebACL",
        "waf:CreateWebACL",
        "waf:DeleteWebACL",
        "waf:UpdateWebACL",
        "waf:ListRules",
        "waf:GetRule",
        "waf:CreateRule",
        "waf:DeleteRule",
        "waf:UpdateRule",
        "waf:ListIPSets",
        "waf:GetIPSet",
        "waf:CreateIPSet",
        "waf:DeleteIPSet",
        "waf:UpdateIPSet",
        "waf:ListByteMatchSets",
        "waf:GetByteMatchSet",
        "waf:CreateByteMatchSet",
        "waf:DeleteByteMatchSet",
        "waf:UpdateByteMatchSet",

        # WAF Regional
        "waf-regional:ListWebACLs",
        "waf-regional:GetWebACL",
        "waf-regional:CreateWebACL",
        "waf-regional:DeleteWebACL",
        "waf-regional:UpdateWebACL",
        "waf-regional:ListRules",
        "waf-regional:GetRule",
        "waf-regional:CreateRule",
        "waf-regional:DeleteRule",
        "waf-regional:UpdateRule",

        # WAFv2
        "wafv2:ListWebACLs",
        "wafv2:GetWebACL",
        "wafv2:CreateWebACL",
        "wafv2:DeleteWebACL",
        "wafv2:UpdateWebACL",
        "wafv2:ListRuleGroups",
        "wafv2:GetRuleGroup",
        "wafv2:CreateRuleGroup",
        "wafv2:DeleteRuleGroup",
        "wafv2:UpdateRuleGroup",
        "wafv2:ListIPSets",
        "wafv2:GetIPSet",
        "wafv2:CreateIPSet",
        "wafv2:DeleteIPSet",
        "wafv2:UpdateIPSet",

        # WorkDocs
        "workdocs:DescribeUsers",
        "workdocs:DescribeFolders",
        "workdocs:DescribeDocuments",

        # WorkLink
        "worklink:ListFleets",
        "worklink:DescribeFleet",
        "worklink:CreateFleet",
        "worklink:DeleteFleet",

        # WorkMail
        "workmail:ListOrganizations",
        "workmail:ListUsers",
        "workmail:ListGroups",

        # WorkSpaces
        "workspaces:DescribeWorkspaces",
        "workspaces:DescribeWorkspaceDirectories",
        "workspaces:DescribeWorkspaceBundles",
        "workspaces:CreateWorkspaces",
        "workspaces:RebootWorkspaces",
        "workspaces:RebuildWorkspaces",
        "workspaces:TerminateWorkspaces",

        # X-Ray
        "xray:GetTraceSummaries",
        "xray:GetTraceGraph",
    ]


def known_iam_actions(prefix):
    """Return known IAM actions for a prefix, e.g. all ec2 actions"""
    # This could be memoized for performance improvements
    knowledge = pipe(all_known_iam_permissions(),
                     mapz(_parse_action),
                     groupbyz(lambda x: x.prefix))

    return knowledge.get(prefix, [])
