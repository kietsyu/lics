from collections.abc import Callable


def conversation_loop(
    input_function: Callable[[str], str] = input,
    output_function: Callable[[str], None] = print
) -> None:

    try:
        while True:
            user_input: str = input_function("You: ").strip()

            if user_input in {"exit", "quit"}:
                break

            if not user_input:
                continue

            output_function(f"LICS: I received: {user_input}")

    except (EOFError, KeyboardInterrupt):
        output_function("\nLICS is shutting down.")

    output_function("Goodbye.")


def main() -> None:
    print("LICS is running.")
    conversation_loop()


if __name__ == "__main__":
    main()
