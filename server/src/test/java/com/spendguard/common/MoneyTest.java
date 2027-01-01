package com.spendguard.common;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MoneyTest {

    @Test
    void zeroAmountIsRejected() {
        assertThatThrownBy(() -> Money.requirePositive(0))
                .isInstanceOf(InvalidMoneyException.class)
                .hasMessage("Amount must be positive");
    }

    @Test
    void negativeAmountIsRejected() {
        assertThatThrownBy(() -> Money.requirePositive(-100))
                .isInstanceOf(InvalidMoneyException.class)
                .hasMessage("Amount must be positive");
    }

    @Test
    void additionOverflowIsRejected() {
        assertThatThrownBy(() -> Money.add(Long.MAX_VALUE, 1))
                .isInstanceOf(InvalidMoneyException.class)
                .hasMessage("Amount is too large");
    }
}