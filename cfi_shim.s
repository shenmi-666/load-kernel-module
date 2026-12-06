
	.section .text,"ax",%progbits
	.p2align 12
	.global __cfi_check
	.type   __cfi_check, %function
__cfi_check:
	bti	c
	ret
	.size __cfi_check, . - __cfi_check
