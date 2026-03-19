"""Logic to guess related IAM statements"""
from trailscraper.iam import PolicyDocument, Statement


def _guess_actions(actions, allowed_prefixes):
    """Guess additional create actions"""
    # Normalize actions to a list (could be a string or list)
    if isinstance(actions, str):
        actions = [actions]

    guessed_actions = []
    for action in actions:
        if ':' in action:
            service_prefix = action.split(':')[0]
            if service_prefix in allowed_prefixes:
                # Add Create* action for this service
                guessed_actions.append(f"{service_prefix}:Create*")

    return guessed_actions


def _extend_statement(statement, allowed_prefixes):
    extended_actions = _guess_actions(statement.Action, allowed_prefixes)
    if extended_actions:
        return [statement, Statement(Action=extended_actions,
                                     Effect=statement.Effect,
                                     Resource=["*"])]

    return [statement]


def guess_statements(policy, allowed_prefixes):
    """Guess additional create actions"""
    extended_statements = [item for statement in policy.Statement[1:]
                           for item in _extend_statement(statement, allowed_prefixes)]

    return PolicyDocument(Version=policy.Version, Statement=extended_statements)
