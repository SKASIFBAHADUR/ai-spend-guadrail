// Money.java
package com.spendguard.common;

public final class Money {
    private Money() {}

    public static long requirePositive(long paise) {
        if (paise <= 0) throw new InvalidMoneyException("Amount must be positive");
        return paise;
    }

    public static long add(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException e) {
            throw new InvalidMoneyException("Amount is too large");
        }
    }
}