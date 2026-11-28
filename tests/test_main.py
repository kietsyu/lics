import unittest

from lics.main import conversation_loop


class TestMain(unittest.TestCase):
    def test_conversation_loop(self) -> None:
        inputs = iter(["hello", "quit"])
        outputs: list[str] = []

        def fake_input(prompt: str) -> str:
            return next(inputs)

        def fake_output(response: str) -> None:
            outputs.append(response)

        conversation_loop(fake_input, fake_output)

        self.assertEqual(
            outputs, [
                "LICS: I received: hello",
                "Goodbye.",
            ],
        )


if __name__ == "__main__":
    unittest.main()
