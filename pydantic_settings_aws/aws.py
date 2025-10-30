import json
from typing import Any, AnyStr, Dict, Literal, Optional, Type, Union

import boto3  # type: ignore[import-untyped]
from pydantic import ValidationError
from pydantic_settings import BaseSettings

from .logger import logger
from .models import AwsSecretsArgs, AwsSession

AWSService = Literal["ssm", "secretsmanager"]

ClientParam = Literal["secrets_client", "ssm_client"]

_client_cache: Dict[str, Any] = {}


def get_ssm_content(settings: Type[BaseSettings], field_name: str, ssm_info:
    Optional[Union[Dict[Any, AnyStr], AnyStr]]=None) ->Optional[str]:
    """TODO: Implement this function"""
    # If ssm_info is provided, it can be a string (the parameter name) or a dictionary.
    if ssm_info:
        if isinstance(ssm_info, str):
            parameter_name = ssm_info
        elif isinstance(ssm_info, dict):
            # If it's a dict, assume it contains the parameter name under a 'Name' key.
            # This is a common pattern for passing arguments to boto3.
            parameter_name = ssm_info.get("Name")
        else:
            # Invalid type provided in ssm_info
            raise TypeError(
                f"ssm_info for field '{field_name}' must be a string or a dictionary, "
                f"but got {type(ssm_info)}."
            )
    else:
        # If ssm_info is not provided, construct the parameter name from the settings.
        # The convention is to look for a key in model_config named "ssm_{field_name}".
        logger.debug(
            f"ssm_info not provided for '{field_name}'. "
            "Attempting to construct from settings."
        )
        parameter_name = settings.model_config.get(f"ssm_{field_name}")

    # Ensure the parameter name was successfully resolved.
    if not parameter_name:
        logger.error(f"SSM Parameter name for field '{field_name}' could not be determined.")
        raise ValueError(f"SSM Parameter name for field '{field_name}' could not be determined.")

    # Create an SSM client using the existing helper function.
    client = _create_client_from_settings(settings, "ssm", "ssm_client")

    try:
        logger.debug(f"Getting SSM parameter '{parameter_name}' with boto3 client")
        response = client.get_parameter(Name=parameter_name, WithDecryption=True)
        # The parameter's value is located in the 'Value' key of the 'Parameter' dictionary.
        return response.get("Parameter", {}).get("Value")
    except Exception as e:
        # Catch potential boto3 errors (e.g., ParameterNotFound) and re-raise with more context.
        logger.error(
            f"Failed to get SSM parameter '{parameter_name}' for field '{field_name}'. "
            f"Error: {e}"
        )
        raise


def get_secrets_content(settings: Type[BaseSettings]) -> Dict[str, Any]:
    client = _create_client_from_settings(
        settings, "secretsmanager", "secrets_client"
    )
    secrets_args: AwsSecretsArgs = _get_secrets_args(settings)

    logger.debug("Getting secrets manager value with boto3 client")
    secret_response = client.get_secret_value(
        **secrets_args.model_dump(by_alias=True, exclude_none=True)
    )

    secrets_content = _get_secrets_content(secret_response)

    if not secrets_content:
        logger.warning(
            "Secrets content was not present neither in SecretString nor SecretBinary"
        )
        raise ValueError("Could not get secrets content")

    try:
        return json.loads(secrets_content)
    except json.decoder.JSONDecodeError as json_err:
        logger.error(
            f"The content of the secrets manager must be a valid json: {json_err}"
        )
        raise json_err


def _get_secrets_args(settings: Type[BaseSettings]) -> AwsSecretsArgs:
    logger.debug(
        "Extracting settings prefixed with secrets_, except _client and _dir"
    )
    args: Dict[str, Any] = {
        k: v
        for k, v in settings.model_config.items()
        if k.startswith("secrets_")
        and k not in ("secrets_client", "secrets_dir")
    }

    try:
        return AwsSecretsArgs(**args)

    except ValidationError as err:
        logger.error(
            f"A validation error was caugth. Please, check all required fields: {err}"
        )
        raise err


def _get_secrets_content(
    secret: Dict[str, Any],
) -> Optional[str]:
    secrets_content: Optional[str] = None

    if "SecretString" in secret and secret.get("SecretString"):
        logger.debug("Extracting content from SecretString.")
        secrets_content = secret.get("SecretString")

    elif "SecretBinary" in secret:
        logger.debug(
            "SecretString was not present. Getting content from SecretBinary."
        )
        secret_binary: Optional[bytes] = secret.get("SecretBinary")

        if secret_binary:
            try:
                secrets_content = secret_binary.decode("utf-8")
            except (AttributeError, ValueError) as err:
                logger.error(f"Error decoding secrets content: {err}")

                raise err

    return secrets_content


def _create_client_from_settings(  # type: ignore[no-untyped-def]
    settings: Type[BaseSettings], service: AWSService, client_param: ClientParam
):
    client = settings.model_config.get(client_param)

    if client:
        return client

    logger.debug("Extracting settings prefixed with aws_")
    args: Dict[str, Any] = {
        k: v for k, v in settings.model_config.items() if k.startswith("aws_")
    }

    session_args = AwsSession(**args)

    return _create_boto3_client(session_args, service)


def _create_boto3_client(session_args: AwsSession, service: AWSService):  # type: ignore[no-untyped-def]
    """Create a boto3 client for the service informed.

    Neither `boto3` nor `pydantic` exceptions will be handled.

    Args:
        session_args (AwsSession): Settings informed in `SettingsConfigDict` to create
            the boto3 session.
        service (str): The service client that will be created.

    Returns:
        boto3.client: An aws service boto3 client.
    """
    cache_key = service + "_" + session_args.session_key()

    if cache_key in _client_cache:
        return _client_cache[cache_key]

    session: boto3.Session = boto3.Session(
        **session_args.model_dump(by_alias=True, exclude_none=True)
    )

    client = session.client(service)
    _client_cache[cache_key] = client

    return client
