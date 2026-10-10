"""pySigma ProcessingPipeline for OCSF mappings."""
from __future__ import annotations

from sigma.pipelines.base import ProcessingPipeline
from sigma.processing.pipeline import ProcessingItem
from sigma.processing.transformations import FieldMappingTransformation

def get_ocsf_pipeline() -> ProcessingPipeline:
    """pySigma ProcessingPipeline for OCSF mappings.

    MAPPINGS:
      Image             -> process.file.path
      ParentImage       -> actor.process.file.path
      CommandLine       -> process.cmd_line
      ParentCommandLine -> unmapped.sysmon.ParentCommandLine
      User              -> user.name
      TargetFilename    -> file.path
      TargetImage       -> process.file.path
      ScriptBlockText   -> process.cmd_line
      DestinationIp     -> dst_endpoint.ip
      DestinationPort   -> dst_endpoint.port
      SourceIp          -> src_endpoint.ip
      Protocol          -> connection_info.protocol_ver
      LogonId           -> unmapped.sysmon.LogonId
      ProcessId         -> unmapped.sysmon.ProcessId
      Provider          -> unmapped.sysmon.Provider
      Channel           -> unmapped.sysmon.Channel
      TargetObject      -> unmapped.sysmon.TargetObject
    """
    return ProcessingPipeline(
        name="OCSF Mapping Pipeline",
        items=[
            ProcessingItem(
                transformation=FieldMappingTransformation({
                    "Image": "process.file.path",
                    "ParentImage": "actor.process.file.path",
                    "CommandLine": "process.cmd_line",
                    "ParentCommandLine": "unmapped.sysmon.ParentCommandLine",
                    "User": "user.name",
                    "TargetFilename": "file.path",
                    "TargetImage": "process.file.path",
                    "ScriptBlockText": "process.cmd_line",
                    "DestinationIp": "dst_endpoint.ip",
                    "DestinationPort": "dst_endpoint.port",
                    "SourceIp": "src_endpoint.ip",
                    "Protocol": "connection_info.protocol_ver",
                    "LogonId": "unmapped.sysmon.LogonId",
                    "ProcessId": "unmapped.sysmon.ProcessId",
                    "Provider": "unmapped.sysmon.Provider",
                    "Channel": "unmapped.sysmon.Channel",
                    "TargetObject": "unmapped.sysmon.TargetObject",
                })
            )
        ]
    )
