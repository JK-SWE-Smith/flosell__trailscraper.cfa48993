"""Functions responsible for generating a policy from a set of CloudTrail Records"""

import toolz
from toolz import pipe
from toolz.curried import filter as filterz
from toolz.curried import map as mapz
from toolz.curried import sorted as sortedz

from trailscraper.cloudtrail import Record
from trailscraper.iam import PolicyDocument, Statement


def _combine_statements_by(key):
    """TODO: Implement this function"""
    
    def combine_actions(action1, action2):
        if action1 == action2:
            return action1
        elif isinstance(action1, list) and isinstance(action2, list):
            return action1 + action2
        elif isinstance(action1, list):
            return action1 + [action2]
        elif isinstance(action2, list):
            return [action1] + action2
        else:
            return [action1, action2]
    
    def combine_resources(resource1, resource2):
        if resource1 == resource2:
            return resource1
        elif isinstance(resource1, list) and isinstance(resource2, list):
            return resource1 + resource2
        elif isinstance(resource1, list):
            return resource1 + [resource2]
        elif isinstance(resource2, list):
            return [resource1] + resource2
        else:
            return [resource1, resource2]
    
    def merge_statements(stmt1, stmt2):
        same_resource = (stmt1.Resource == stmt2.Resource)
        same_action = (stmt1.Action == stmt2.Action)
        
        if same_resource and not same_action:
            # Grouping by Resource: keep Resource, combine Actions
            return Statement(
                Effect=stmt1.Effect,
                Action=combine_actions(stmt1.Action, stmt2.Action),
                Resource=stmt1.Resource
            )
        elif same_action and not same_resource:
            # Grouping by Action: keep Action, combine Resources
            return Statement(
                Effect=stmt1.Effect,
                Action=stmt1.Action,
                Resource=combine_resources(stmt1.Resource, stmt2.Resource)
            )
        else:
            # Combine both Actions and Resources
            return Statement(
                Effect=stmt1.Effect,
                Action=combine_actions(stmt1.Action, stmt2.Action),
                Resource=combine_resources(stmt1.Resource, stmt2.Resource)
            )
    
    def combine(statements):
        grouped = toolz.groupby(key, statements)
        return [toolz.reduce(merge_statements, group) for group in grouped.values()]
    
    return combine


def generate_policy(selected_records):
    """Generates a policy from a set of records"""
    statements = pipe(selected_records,
                      mapz(Record.to_statement),
                      filterz(lambda statement: statement is not None),
                      _combine_statements_by(lambda statement: statement.Resource),
                      _combine_statements_by(lambda statement: statement.Action),
                      sortedz())

    return PolicyDocument(
        Version="2012-10-17",
        Statement=statements,
    )
