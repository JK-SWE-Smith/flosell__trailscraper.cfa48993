"""Helper Methods to get service definition information out of the boto library"""
import gzip
import json
from importlib.resources import files

import botocore.data


def boto_services():
    """Returns all AWS service names supported by the boto library"""
    return [entry.name for entry in files(botocore.data).iterdir() if entry.is_dir()]


def boto_service_definition(servicename):
    """Returns the boto definition for a particular AWS service"""
    service_dir = files(botocore.data).joinpath(servicename)
    # The service definition is typically in a file like service-2.json
    # We need to find the JSON file in the service directory
    for entry in service_dir.iterdir():
        if entry.is_file() and entry.suffix == '.json':
            with open(entry, 'r') as f:
                return json.load(f)
    return None


def boto_operation_definition(servicename, operationname):
    """Returns the boto definition for a particular AWS service and operation"""
    service_definition = boto_service_definition(servicename)
    return service_definition['operations'][operationname]
