"""Activity tracking utilities for CVE solver agents."""

from openhands.sdk import Conversation
from openhands.sdk.event.llm_convertible import ActionEvent


def get_latest_action_description(conversation: Conversation) -> str:
    """Extract the most recent action from conversation events and format it as a one-line description."""
    try:
        events = conversation.state.events
        # Find the most recent ActionEvent
        for event in reversed(events):
            if isinstance(event, ActionEvent) and event.action:
                action = event.action
                tool_name = event.tool_name
                
                # Format based on tool type
                if tool_name == "file_editor":
                    command = getattr(action, 'command', '')
                    path = getattr(action, 'path', '')
                    if command == 'view':
                        return f"Viewing file {path}"
                    elif command == 'create':
                        return f"Creating file {path}"
                    elif command == 'str_replace':
                        return f"Editing file {path}"
                    elif command == 'insert':
                        return f"Inserting into file {path}"
                    else:
                        return f"File operation on {path}"
                        
                elif tool_name == "terminal":
                    command = getattr(action, 'command', '')
                    if command:
                        # Strip everything up to and including the first && if present
                        if '&&' in command:
                            command = command.split('&&', 1)[1].strip()
                        
                        # Truncate long commands
                        cmd_preview = command[:50] + "..." if len(command) > 50 else command
                        return f"Running: {cmd_preview}"
                    else:
                        return "Running terminal command"
                        
                elif tool_name == "task_tracker":
                    return "Updating task tracker"
                    
                elif tool_name == "browser_use":
                    return "Using browser"
                    
                else:
                    # Generic fallback
                    return f"Using {tool_name}"
                    
        # No ActionEvent found
        return "Starting analysis"
        
    except Exception:
        # Fallback if anything goes wrong
        return "Working on vulnerability"