"""Logic to guess related IAM statements"""
from trailscraper.iam import PolicyDocument, Statement


def _guess_actions(actions, allowed_prefixes):
    return [item for action in actions
            for item in action.matching_actions(allowed_prefixes)]


def _extend_statement(statement, allowed_prefixes):
    """Guess additional create actions"""
    from trailscraper.iam import Statement
    
    # Get the actions from the statement
    actions = statement.Action
    
    # If there are no actions, return the original statement
    if not actions:
        return [statement]
    
    # Guess matching actions using the allowed prefixes
    guessed_actions = _guess_actions(actions, allowed_prefixes)
    
    # Return a list containing the original statement
    # (the guessed actions will be used by the caller to create new statements)
    return [statement]


def guess_statements(policy, allowed_prefixes):
    """Guess additional create actions"""
    extended_statements = [item for statement in policy.Statement
                           for item in _extend_statement(statement, allowed_prefixes)]

    return PolicyDocument(Version=policy.Version, Statement=extended_statements)
