"""
Channel configuration API routes.

Provides REST endpoints for managing notification channel configurations.
"""

import logging
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database import get_db
from app.schemas.alerts import (
    ChannelConfigCreate,
    ChannelConfigUpdate,
    ChannelConfigResponse,
    ChannelTestRequest,
    ChannelType,
)
from app.models.alert import ChannelConfig
from app.channels import channel_registry, create_channel_from_config


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/channels", tags=["channels"])


@router.get("/available")
async def available_channel_types():
    """
    Get list of available channel types and their config fields.
    """
    channel_metadata = {
        "email": {
            "name": "Email",
            "description": "Send alerts via SMTP email",
            "config_fields": ["smtp_host", "smtp_port", "from_email", "recipients"],
        },
        "slack": {
            "name": "Slack",
            "description": "Send alerts to Slack via webhook",
            "config_fields": ["webhook_url", "username"],
        },
        "discord": {
            "name": "Discord",
            "description": "Send alerts to Discord via webhook",
            "config_fields": ["webhook_url", "username"],
        },
        "telegram": {
            "name": "Telegram",
            "description": "Send alerts via Telegram Bot API",
            "config_fields": ["bot_token", "chat_id"],
        },
        "pagerduty": {
            "name": "PagerDuty",
            "description": "Send alerts as PagerDuty incidents",
            "config_fields": ["integration_key"],
        },
        "webhook": {
            "name": "Webhook",
            "description": "POST Augur-compatible events to an HTTP endpoint",
            "config_fields": ["url", "headers", "timeout_seconds"],
        },
    }
    available = [
        {
            "type": channel_type.value,
            "name": metadata["name"],
            "description": metadata["description"],
            "config_fields": metadata["config_fields"],
        }
        for channel_type in ChannelType
        if (metadata := channel_metadata.get(channel_type.value))
    ]
    return {"channels": available}


@router.get("/", response_model=List[ChannelConfigResponse])
async def list_channels(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    enabled_only: bool = False,
    db: AsyncSession = Depends(get_db),
):
    """
    List all channel configurations.

    Args:
        skip: Number of records to skip (pagination)
        limit: Maximum number of records to return
        enabled_only: Only return enabled channels
        db: Database session

    Returns:
        List of channel configurations
    """
    query = select(ChannelConfig).order_by(desc(ChannelConfig.created_at))

    if enabled_only:
        query = query.where(ChannelConfig.enabled == True)

    query = query.offset(skip).limit(limit)

    result = await db.execute(query)
    records = result.scalars().all()

    return [
        ChannelConfigResponse(
            id=r.id,
            name=r.name,
            channel_type=r.channel_type,
            enabled=r.enabled,
            severity_min=r.severity_min,
            config=r.config,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in records
    ]


@router.post("/", response_model=ChannelConfigResponse, status_code=201)
async def create_channel(config: ChannelConfigCreate, db: AsyncSession = Depends(get_db)):
    """
    Create a new channel configuration.

    Args:
        config: Channel configuration data
        db: Database session

    Returns:
        Created channel configuration

    Raises:
        HTTPException: If channel type is invalid or name already exists
    """
    # Validate channel type
    valid_types = [c.value for c in ChannelType]
    if config.channel_type.value not in valid_types:
        raise HTTPException(
            status_code=400, detail=f"Invalid channel type. Must be one of: {valid_types}"
        )

    # Check for duplicate name
    result = await db.execute(select(ChannelConfig).where(ChannelConfig.name == config.name))
    if result.scalar_one_or_none():
        raise HTTPException(
            status_code=400, detail=f"Channel with name '{config.name}' already exists"
        )

    # Create database record
    record = ChannelConfig(
        name=config.name,
        channel_type=config.channel_type.value,
        config=config.config,
        enabled=config.enabled,
        severity_min=config.severity_min.value,
    )

    db.add(record)
    await db.commit()
    await db.refresh(record)

    # Register in runtime registry
    channel = create_channel_from_config(
        config.channel_type.value,
        {
            "config": config.config,
            "enabled": config.enabled,
            "severity_min": config.severity_min.value,
        },
    )

    if channel:
        channel_registry.register_channel(config.name, channel)

    return ChannelConfigResponse(
        id=record.id,
        name=record.name,
        channel_type=record.channel_type,
        enabled=record.enabled,
        severity_min=record.severity_min,
        config=record.config,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


@router.get("/{channel_id}", response_model=ChannelConfigResponse)
async def get_channel(channel_id: int, db: AsyncSession = Depends(get_db)):
    """
    Get a specific channel configuration.

    Args:
        channel_id: Channel ID
        db: Database session

    Returns:
        Channel configuration

    Raises:
        HTTPException: If channel not found
    """
    result = await db.execute(select(ChannelConfig).where(ChannelConfig.id == channel_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Channel not found")

    return ChannelConfigResponse(
        id=record.id,
        name=record.name,
        channel_type=record.channel_type,
        enabled=record.enabled,
        severity_min=record.severity_min,
        config=record.config,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


@router.patch("/{channel_id}", response_model=ChannelConfigResponse)
async def update_channel(
    channel_id: int, config: ChannelConfigUpdate, db: AsyncSession = Depends(get_db)
):
    """
    Update a channel configuration.

    Args:
        channel_id: Channel ID
        config: Updated configuration
        db: Database session

    Returns:
        Updated channel configuration

    Raises:
        HTTPException: If channel not found
    """
    result = await db.execute(select(ChannelConfig).where(ChannelConfig.id == channel_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Channel not found")

    # Update fields if provided
    if config.name is not None:
        record.name = config.name
    if config.enabled is not None:
        record.enabled = config.enabled
    if config.severity_min is not None:
        record.severity_min = config.severity_min.value
    if config.config is not None:
        record.config = config.config

    await db.commit()
    await db.refresh(record)

    # Update runtime registry
    channel = create_channel_from_config(
        record.channel_type,
        {
            "config": record.config,
            "enabled": record.enabled,
            "severity_min": record.severity_min,
        },
    )

    if channel:
        channel_registry.register_channel(record.name, channel)

    return ChannelConfigResponse(
        id=record.id,
        name=record.name,
        channel_type=record.channel_type,
        enabled=record.enabled,
        severity_min=record.severity_min,
        config=record.config,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


@router.delete("/{channel_id}", status_code=204)
async def delete_channel(channel_id: int, db: AsyncSession = Depends(get_db)):
    """
    Delete a channel configuration.

    Args:
        channel_id: Channel ID
        db: Database session

    Raises:
        HTTPException: If channel not found
    """
    result = await db.execute(select(ChannelConfig).where(ChannelConfig.id == channel_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Channel not found")

    # Remove from registry
    channel_registry.remove_channel(record.name)

    # Delete from database
    await db.delete(record)
    await db.commit()


@router.post("/{channel_id}/test")
async def test_channel(
    channel_id: int, test_request: ChannelTestRequest, db: AsyncSession = Depends(get_db)
):
    """
    Test a channel configuration by sending a test notification.

    Args:
        channel_id: Channel ID
        test_request: Test message configuration
        db: Database session

    Returns:
        Test result

    Raises:
        HTTPException: If channel not found or test failed
    """
    result = await db.execute(select(ChannelConfig).where(ChannelConfig.id == channel_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Channel not found")

    # Get or create channel from registry
    channel = channel_registry.get_channel(record.name)

    if not channel:
        # Try to create from database config
        channel = create_channel_from_config(
            record.channel_type,
            {
                "config": record.config,
                "enabled": record.enabled,
            },
        )
        if channel:
            channel_registry.register_channel(record.name, channel)

    if not channel:
        raise HTTPException(
            status_code=400, detail=f"Cannot create channel for type: {record.channel_type}"
        )

    # Try async test method first
    if hasattr(channel, "test_async"):
        success = await channel.test_async()
    elif hasattr(channel, "send_async"):
        from app.schemas.alerts import AlertEvent

        test_alert = AlertEvent(
            title="Test Alert",
            message=test_request.test_message,
            severity=test_request.test_severity,
            source="Alerting Service Test",
        )
        success = await channel.send_async(test_alert)
    else:
        success = channel.test(test_request.test_message)

    if success:
        return {"status": "success", "message": "Test notification sent"}
    else:
        raise HTTPException(
            status_code=400, detail="Failed to send test notification. Check channel configuration."
        )
