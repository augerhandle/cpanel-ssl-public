import argparse
import os
import sys
import unittest

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
BLUE_BOLD = "\033[1;34m"
RESET = "\033[0m"


class BannerTextTestResult(unittest.TextTestResult):
    """Print colored SUITE_BANNER headers and test status labels."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._last_module: str | None = None
        is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self._use_color = is_tty and not os.environ.get("NO_COLOR")

    def _color(self, text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if self._use_color else text

    def startTest(self, test: unittest.TestCase) -> None:
        module_name = test.__module__
        if module_name != self._last_module:
            self._last_module = module_name
            mod = sys.modules.get(module_name)
            banner = getattr(mod, "SUITE_BANNER", module_name)
            self.stream.writeln(f"\n{self._color(f'=== {banner} ===', BLUE_BOLD)}")
        super().startTest(test)

    def addSuccess(self, test: unittest.TestCase) -> None:
        unittest.TestResult.addSuccess(self, test)
        if self.showAll:
            self.stream.writeln(self._color("ok", GREEN))
            self.stream.flush()
        elif self.dots:
            self.stream.write(self._color(".", GREEN))
            self.stream.flush()

    def addError(self, test: unittest.TestCase, err) -> None:
        unittest.TestResult.addError(self, test, err)
        if self.showAll:
            self.stream.writeln(self._color("ERROR", RED))
            self.stream.flush()
        elif self.dots:
            self.stream.write(self._color("E", RED))
            self.stream.flush()

    def addFailure(self, test: unittest.TestCase, err) -> None:
        unittest.TestResult.addFailure(self, test, err)
        if self.showAll:
            self.stream.writeln(self._color("FAIL", RED))
            self.stream.flush()
        elif self.dots:
            self.stream.write(self._color("F", RED))
            self.stream.flush()

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        unittest.TestResult.addSkip(self, test, reason)
        if self.showAll:
            self.stream.writeln(self._color(f"skipped {reason!r}", YELLOW))
            self.stream.flush()
        elif self.dots:
            self.stream.write(self._color("s", YELLOW))
            self.stream.flush()


class BannerTextTestRunner(unittest.TextTestRunner):
    resultclass = BannerTextTestResult


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the project test suites.")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument(
        "--offline",
        action="store_true",
        help="run offline tests",
    )
    selection.add_argument("--sandbox", action="store_true", help="run sandbox endpoint tests")
    selection.add_argument("--cpanel", action="store_true", help="run cPanel endpoint tests")
    selection.add_argument("--all", action="store_true", help="run all test suites")
    args = parser.parse_args()

    loader = unittest.defaultTestLoader
    if args.all:
        suite = unittest.TestSuite(
            [
                loader.discover(start_dir="tests/offline", pattern="test_*.py", top_level_dir="."),
                loader.discover(start_dir="tests/sandbox", pattern="test_*.py", top_level_dir="."),
                loader.discover(start_dir="tests/cpanel", pattern="test_*.py", top_level_dir="."),
            ]
        )
    else:
        target_dir = (
            "tests/offline"
            if args.offline
            else "tests/sandbox"
            if args.sandbox
            else "tests/cpanel"
        )
        suite = loader.discover(start_dir=target_dir, pattern="test_*.py", top_level_dir=".")

    runner = BannerTextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())