#include <stdio.h>
#include <stdint.h>
#include "model/ddos_dt_integer.h"

int main(void)
{
    uint32_t features[20];

    while (scanf("%u", &features[0]) == 1) {
        for (int i = 1; i < 20; i++) {
            if (scanf("%u", &features[i]) != 1)
                return 1;
        }

        int prediction = ddos_dt_predict_integer(features);
        printf("%d\n", prediction);
    }

    return 0;
}
