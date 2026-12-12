# /code/src/handlers/trusted_sender_action.py

import json

from services.trusted_sender_service import TrustedSenderService

service = TrustedSenderService()

def lambda_handler(event, context):

    try:
        body = json.loads(event["body"])

        result = service.process_action(body)

        return {
            "statusCode": 200,
            "headers": {
                "Content-Type": "application/json"
            },
            "body": json.dumps(result)
        }

    except ValueError as ex:

        return {
            "statusCode": 400,
            "body": json.dumps({
                "status": "error",
                "message": str(ex)
            })
        }

    except Exception as ex:

        return {
            "statusCode": 500,
            "body": json.dumps({
                "status": "error",
                "message": "Internal server error"
            })
        }