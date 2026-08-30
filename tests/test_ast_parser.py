import pytest
from backend.app.services.code_ast_parser import code_ast_parser


def test_extract_symbols_from_python_code():
    code = (
        "class PaymentService:\n"
        "    def charge_card(self, amount):\n"
        "        if amount <= 0:\n"
        "            raise ValueError('Invalid amount')\n"
        "        return True\n"
        "\n"
        "def helper_func():\n"
        "    return 42\n"
    )
    symbols = code_ast_parser.extract_symbols(code)
    names = [s.name for s in symbols]

    assert "PaymentService" in names
    assert "PaymentService.charge_card" in names
    assert "helper_func" in names


def test_stack_trace_error_location_extraction():
    trace = (
        'Traceback (most recent call last):\n'
        '  File "/var/app/core/engine.py", line 42, in execute_transaction\n'
        '    result = self.runner.run()\n'
        '  File "services/checkout.py", line 18, in process_checkout\n'
        '    discount = user.profile.rate\n'
        "AttributeError: 'NoneType' object has no attribute 'rate'"
    )
    file_path, line_no = code_ast_parser._extract_error_location(trace, "fallback.py")
    assert file_path == "services/checkout.py"
    assert line_no == 18


def test_end_to_end_ast_analysis():
    code = (
        "def process_checkout(user, cart):\n"
        "    # Line 2\n"
        "    discount = user.profile.rate\n"
        "    return cart.total * discount\n"
    )
    trace = (
        'Traceback (most recent call last):\n'
        '  File "services/checkout.py", line 3, in process_checkout\n'
        '    discount = user.profile.rate\n'
        "AttributeError: 'NoneType' object has no attribute 'rate'"
    )
    result = code_ast_parser.analyze_stack_trace_and_code(
        stack_trace=trace,
        code_snippet=code,
        fallback_file="services/checkout.py",
        commit_hash="abc1234",
    )

    assert result.offending_symbol == "process_checkout"
    assert result.line_number == 3
    assert "discount = user.profile.rate" in result.context_code
    assert result.blame_info["commit"] == "abc1234"
