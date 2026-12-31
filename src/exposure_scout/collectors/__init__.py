"""Service collectors. Add a new collector here to extend discovery."""

from exposure_scout.collectors.apigateway import ApiGatewayCollector
from exposure_scout.collectors.base import CollectContext, Collector
from exposure_scout.collectors.beanstalk import BeanstalkCollector
from exposure_scout.collectors.cloudfront import CloudFrontCollector
from exposure_scout.collectors.ec2 import Ec2Collector
from exposure_scout.collectors.eks import EksCollector
from exposure_scout.collectors.elb import ElbCollector
from exposure_scout.collectors.lambda_urls import LambdaUrlCollector
from exposure_scout.collectors.opensearch import OpenSearchCollector
from exposure_scout.collectors.rds import RdsCollector
from exposure_scout.collectors.route53 import Route53Collector
from exposure_scout.collectors.s3 import S3Collector

ALL_COLLECTORS: tuple[type[Collector], ...] = (
    ElbCollector,
    ApiGatewayCollector,
    CloudFrontCollector,
    LambdaUrlCollector,
    Ec2Collector,
    RdsCollector,
    EksCollector,
    OpenSearchCollector,
    S3Collector,
    Route53Collector,
    BeanstalkCollector,
)

__all__ = ["ALL_COLLECTORS", "CollectContext", "Collector"]
