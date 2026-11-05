import unittest
from io import StringIO
from contextlib import redirect_stdout

from lics.main import main


class TestMain(unittest.TestCase):
    def test_main_print_running_message(self) -> None:
        output = StringIO()

        with redirect_stdout(output):
            main()

        self.assertEqual(output.getvalue(), "LICS is running.\n")


if __name__ == "__main__":
    unittest.main()