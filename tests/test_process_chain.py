from c2pa_health_imaging.process_chain import ProcessAction, ProcessChain, parse_process_arg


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
