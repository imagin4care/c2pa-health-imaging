import pytest

from c2pa_health_imaging.process_chain import (
    DIGITAL_SOURCE_TYPE_PREFIX,
    ProcessAction,
    ProcessChain,
    parse_process_arg,
)


def test_process_chain_append_and_serialize():
    chain = ProcessChain().append(ProcessAction(name="acquire", software="CT"))
    chain = chain.append(ProcessAction(name="denoise", software="Tool"))

    data = chain.to_list()
    assert len(data) == 2
    assert data[0]["name"] == "acquire"
    assert data[1]["software"] == "Tool"


def test_parse_process_arg():
    action = parse_process_arg("name=segment;software=AI;param.threshold=0.5")
    assert action.name == "segment"
    assert action.software == "AI"
    assert action.parameters == {"threshold": "0.5"}


def test_source_type_short_name_expands_to_iptc_uri():
    action = parse_process_arg("name=synthesize;source_type=trainedAlgorithmicMedia")
    assert action.source_type == DIGITAL_SOURCE_TYPE_PREFIX + "trainedAlgorithmicMedia"


def test_source_type_uri_preserved():
    uri = DIGITAL_SOURCE_TYPE_PREFIX + "compositeWithTrainedAlgorithmicMedia"
    action = ProcessAction(name="inpaint", source_type=uri)
    assert action.source_type == uri
    assert action.to_dict()["source_type"] == uri


def test_source_type_unknown_rejected():
    with pytest.raises(ValueError, match="digital source type"):
        parse_process_arg("name=synthesize;source_type=notAThing")


def test_source_type_round_trips_through_serialization():
    chain = ProcessChain().append(
        ProcessAction(name="denoise", software="Model v2", source_type="trainedAlgorithmicMedia")
    )
    restored = ProcessChain.from_list(chain.to_list())
    assert restored.actions[0].source_type == DIGITAL_SOURCE_TYPE_PREFIX + "trainedAlgorithmicMedia"
