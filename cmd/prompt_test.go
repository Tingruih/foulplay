package cmd

import (
	"bytes"
	"context"
	"io"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Masked input", func() {
	DescribeTable("echoes masks while preserving the entered password", func(input, password, echo string) {
		var output bytes.Buffer
		value, err := readMaskedInput(strings.NewReader(input), &output)

		Expect(err).NotTo(HaveOccurred())
		Expect(value).To(Equal(password))
		Expect(output.String()).To(Equal(echo))
	},
		Entry("enter", "secret\r", "secret", "******"),
		Entry("newline", "secret\n", "secret", "******"),
		Entry("unicode", "pä密🔑\r", "pä密🔑", "****"),
		Entry("delete", "ab\x7fc\r", "ac", "**\b \b*"),
		Entry("unicode backspace", "a密\bc\r", "ac", "**\b \b*"),
		Entry("backspace on empty input", "\b\x7fa\r", "a", "*"),
		Entry("clear line", "ab\x15c\r", "c", "**\b \b\b \b*"),
		Entry("arrow keys", "ab\x1b[D\x1bOCc\r", "abc", "***"),
		Entry("empty input", "\r", "", ""),
	)

	It("cancels without returning the password on Ctrl-C", func() {
		value, err := readMaskedInput(strings.NewReader("secret\x03"), io.Discard)

		Expect(err).To(MatchError("input interrupted"))
		Expect(value).To(BeEmpty())
	})

	DescribeTable("discards incomplete input", func(input string) {
		value, err := readMaskedInput(strings.NewReader(input), io.Discard)

		Expect(err).To(MatchError(ContainSubstring("EOF")))
		Expect(value).To(BeEmpty())
	},
		Entry("end of stream", "secret"),
		Entry("Ctrl-D", "secret\x04"),
	)
})

var _ = Describe("Line input with a context", func() {
	It("returns the line without its line ending", func() {
		line, err := readLineContext(context.Background(), strings.NewReader("3\r\n"))

		Expect(err).NotTo(HaveOccurred())
		Expect(line).To(Equal("3"))
	})

	It("stops waiting when the context is cancelled during a blocked read", func() {
		reader, writer := io.Pipe()
		DeferCleanup(writer.Close)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)

		go func() {
			_, err := readLineContext(ctx, reader)
			done <- err
		}()

		Consistently(done, "50ms").ShouldNot(Receive())
		cancel()
		Eventually(done).Should(Receive(MatchError(context.Canceled)))
	})

	It("does not read when the context is already cancelled", func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := readLineContext(ctx, strings.NewReader("y\n"))

		Expect(err).To(MatchError(context.Canceled))
	})
})
