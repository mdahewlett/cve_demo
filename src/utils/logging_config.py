"""Logging configuration utilities."""

import logging


def configure_silent_logging():
    """Configure logging to suppress verbose OpenHands SDK output."""
    # Set logging levels for OpenHands components
    logging.getLogger("openhands").setLevel(logging.WARNING)
    logging.getLogger("openhands.sdk").setLevel(logging.WARNING)
    logging.getLogger("openhands.sdk.utils.command").setLevel(logging.WARNING)
    logging.getLogger("openhands.sdk.conversation.state").setLevel(logging.WARNING)
    logging.getLogger("openhands.tools").setLevel(logging.WARNING)
    logging.getLogger("openhands.sdk.agent.base").setLevel(logging.WARNING)
    logging.getLogger("openhands.sdk.conversation.visualizer").setLevel(logging.WARNING)
    
    # Also suppress litellm warnings
    logging.getLogger("litellm").setLevel(logging.ERROR)
    
    # Set root logger to WARNING to catch any other verbose output
    logging.getLogger().setLevel(logging.WARNING)